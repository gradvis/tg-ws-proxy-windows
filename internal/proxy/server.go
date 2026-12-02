package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	dialWS  = dialWebSocket
	dialTCP = func(ctx context.Context, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", address)
	}

	dcRedirects = map[int]string{
		2: "149.154.167.220",
		4: "149.154.167.220",
	}
	dcIPs = map[int]string{
		1: "149.154.175.50", 2: "149.154.167.51", 3: "149.154.175.100",
		4: "149.154.167.91", 5: "149.154.171.5", 203: "91.105.192.100",
	}
	dcTestIPs = map[int]string{
		1: "149.154.175.10", 2: "149.154.167.40", 3: "149.154.175.117",
	}
)

type LogFunc func(string)

type Stats struct {
	Total      int64
	Active     int64
	Rejected   int64
	WebSocket  int64
	Cloudflare int64
	TCP        int64
	BytesUp    int64
	BytesDown  int64
}

type counters struct {
	total, active, rejected    atomic.Int64
	webSocket, cloudflare, tcp atomic.Int64
	bytesUp, bytesDown         atomic.Int64
}

type Server struct {
	cfg     Config
	log     LogFunc
	domains *domainPool
	h2      *h2Pool
	stats   counters

	mu       sync.Mutex
	listener net.Listener
	cancel   context.CancelFunc
	sessions map[*session]struct{}
	wg       sync.WaitGroup
}

type session struct {
	client net.Conn
	reader io.Reader
	writer io.Writer
	mu     sync.Mutex
	up     *upstream
}

func (s *session) setUpstream(up *upstream) {
	s.mu.Lock()
	s.up = up
	s.mu.Unlock()
}

func (s *session) close() {
	s.client.Close()
	s.mu.Lock()
	up := s.up
	s.mu.Unlock()
	if up != nil {
		up.Abort()
	}
}

type upstream struct {
	kind string
	ws   *webSocket
	tcp  net.Conn
	h2   *h2Channel
}

func (u *upstream) Send(data []byte) error {
	if u.ws != nil {
		return u.ws.Send(data)
	}
	return writeAll(u.tcp, data)
}

func (u *upstream) Receive(buffer []byte) ([]byte, error) {
	if u.ws != nil {
		return u.ws.Receive()
	}
	n, err := u.tcp.Read(buffer)
	if n > 0 {
		return buffer[:n], nil
	}
	return nil, err
}

func (u *upstream) Abort() error {
	if u.h2 != nil {
		u.h2.Close()
		return nil
	}
	if u.ws != nil {
		return u.ws.Abort()
	}
	if u.tcp != nil {
		return u.tcp.Close()
	}
	return nil
}

func NewServer(cfg Config, log LogFunc) *Server {
	if log == nil {
		log = func(string) {}
	}
	return &Server{cfg: cfg, log: log, domains: newDomainPool(), h2: newH2Pool(), sessions: make(map[*session]struct{})}
}

func (s *Server) Stats() Stats {
	return Stats{
		Total: s.stats.total.Load(), Active: s.stats.active.Load(), Rejected: s.stats.rejected.Load(),
		WebSocket: s.stats.webSocket.Load(), Cloudflare: s.stats.cloudflare.Load(), TCP: s.stats.tcp.Load(),
		BytesUp: s.stats.bytesUp.Load(), BytesDown: s.stats.bytesDown.Load(),
	}
}

func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener == nil {
		return nil
	}
	return s.listener.Addr()
}

func (s *Server) Run(ctx context.Context) error {
	if err := s.cfg.Validate(); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", s.cfg.Address())
	if err != nil {
		return fmt.Errorf("listen on %s: %w", s.cfg.Address(), err)
	}
	s.mu.Lock()
	if s.listener != nil {
		s.mu.Unlock()
		listener.Close()
		return fmt.Errorf("proxy server is already running")
	}
	s.listener = listener
	s.cancel = cancel
	s.mu.Unlock()
	s.log("Прокси запущен: " + listener.Addr().String())
	go func() {
		<-ctx.Done()
		s.Close()
	}()

	var runErr error
	for {
		client, err := listener.Accept()
		if err != nil {
			if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
				runErr = err
			}
			break
		}
		if tcp, ok := client.(*net.TCPConn); ok {
			tcp.SetNoDelay(true)
			tcp.SetKeepAlive(true)
		}
		sess := &session{client: client}
		s.mu.Lock()
		s.sessions[sess] = struct{}{}
		s.mu.Unlock()
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handleClient(ctx, sess)
		}()
	}
	s.closeSessions()
	s.wg.Wait()
	s.h2.Close()
	listener.Close()
	s.mu.Lock()
	s.listener = nil
	s.cancel = nil
	s.mu.Unlock()
	s.log("Прокси остановлен")
	return runErr
}

func (s *Server) Close() {
	s.mu.Lock()
	cancel := s.cancel
	listener := s.listener
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if listener != nil {
		listener.Close()
	}
	s.closeSessions()
}

func (s *Server) closeSessions() {
	s.mu.Lock()
	sessions := make([]*session, 0, len(s.sessions))
	for sess := range s.sessions {
		sessions = append(sessions, sess)
	}
	s.mu.Unlock()
	for _, sess := range sessions {
		sess.close()
	}
}

func (s *Server) maskFakeTLS(ctx context.Context, client net.Conn, input io.Reader, mask *fakeTLSMaskingError) {
	dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	remote, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", net.JoinHostPort(mask.domain, "443"))
	cancel()
	if err != nil {
		return
	}
	defer remote.Close()
	if tcp, ok := remote.(*net.TCPConn); ok {
		tcp.SetNoDelay(true)
	}
	deadline := time.Now().Add(30 * time.Second)
	remote.SetDeadline(deadline)
	client.SetDeadline(deadline)
	if err := writeAll(remote, mask.initialData); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(remote, input)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, remote)
		done <- struct{}{}
	}()
	<-done
	client.Close()
	remote.Close()
	<-done
}

func (s *Server) handleClient(ctx context.Context, sess *session) {
	client := sess.client
	defer func() {
		sess.close()
		s.mu.Lock()
		delete(s.sessions, sess)
		s.mu.Unlock()
		s.stats.active.Add(-1)
	}()
	s.stats.total.Add(1)
	s.stats.active.Add(1)
	client.SetReadDeadline(time.Now().Add(10 * time.Second))
	sess.reader = client
	sess.writer = client
	if domain := strings.TrimSpace(s.cfg.FakeTLSDomain); domain != "" {
		buffered := bufio.NewReader(client)
		first, err := buffered.ReadByte()
		if err != nil {
			return
		}
		if first == 0x16 {
			secret, _ := s.cfg.SecretBytes()
			reader, writer, err := defaultFakeTLS.accept(buffered, client, secret, domain, []byte{first})
			if err != nil {
				var mask *fakeTLSMaskingError
				if errors.As(err, &mask) {
					s.maskFakeTLS(ctx, client, buffered, mask)
				}
				return
			}
			sess.reader = reader
			sess.writer = writer
		} else {
			if err := buffered.UnreadByte(); err != nil {
				return
			}
			sess.reader = buffered
		}
	}
	init := make([]byte, handshakeLen)
	if _, err := io.ReadFull(sess.reader, init); err != nil {
		return
	}
	secret, _ := s.cfg.SecretBytes()
	h, err := parseHandshake(init, secret)
	if err != nil || h.prepareRelay() != nil {
		s.stats.rejected.Add(1)
		s.log("Отклонено неверное MTProto-рукопожатие")
		return
	}
	client.SetReadDeadline(time.Time{})
	dc, media, test := h.target()
	up, err := s.connectUpstream(ctx, dc, media, test)
	if err != nil {
		s.log(fmt.Sprintf("DC%d: маршрут недоступен (%v)", dc, err))
		return
	}
	sess.setUpstream(up)
	if up.h2 == nil {
		if err := sendRelayInit(up, h.relayInit); err != nil {
			s.log(fmt.Sprintf("DC%d: не удалось инициализировать канал (%v)", dc, err))
			return
		}
	}
	switch up.kind {
	case "WebSocket":
		s.stats.webSocket.Add(1)
	case "Cloudflare", "HTTP/2":
		s.stats.cloudflare.Add(1)
	case "TCP":
		s.stats.tcp.Add(1)
	}
	s.log(fmt.Sprintf("DC%d: %s", dc, up.kind))
	if up.h2 != nil {
		s.bridgeH2(ctx, sess, h, up.h2)
	} else {
		s.bridge(ctx, sess, h, up)
	}
}

func (s *Server) connectUpstream(ctx context.Context, dc int, media, test bool) (*upstream, error) {
	var errs []error
	if target := dcRedirects[dc]; target != "" {
		dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		ws, err := dialDCWebSocket(dialCtx, dc, media, test, target)
		cancel()
		if err == nil {
			return &upstream{kind: "WebSocket", ws: ws}, nil
		}
		errs = append(errs, fmt.Errorf("WebSocket: %w", err))
	}
	if s.cfg.Cloudflare && !test && dcIPs[dc] != "" {
		dialCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
		up, err := s.connectCloudflare(dialCtx, dc, media)
		cancel()
		if err == nil {
			return up, nil
		}
		errs = append(errs, fmt.Errorf("Cloudflare: %w", err))
	}
	ip := dcIPs[dc]
	if test {
		ip = dcTestIPs[dc]
	}
	if ip != "" {
		dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		conn, err := dialTCP(dialCtx, net.JoinHostPort(ip, "443"))
		cancel()
		if err == nil {
			if tcp, ok := conn.(*net.TCPConn); ok {
				tcp.SetNoDelay(true)
				tcp.SetKeepAlive(true)
			}
			return &upstream{kind: "TCP", tcp: conn}, nil
		}
		errs = append(errs, fmt.Errorf("TCP: %w", err))
	}
	if len(errs) == 0 {
		return nil, fmt.Errorf("неизвестный DC")
	}
	return nil, errors.Join(errs...)
}

func dialDCWebSocket(ctx context.Context, dc int, media, test bool, target string) (*webSocket, error) {
	wsDC := dc
	if dc == 203 {
		wsDC = 2
	}
	domains := []string{"kws" + strconv.Itoa(wsDC) + ".web.telegram.org"}
	if media {
		domains = []string{
			"kws" + strconv.Itoa(wsDC) + "-1.web.telegram.org",
			"kws" + strconv.Itoa(wsDC) + ".web.telegram.org",
		}
	}
	path := "/apiws"
	if test {
		path = "/apiws_test"
	}
	var lastErr error
	for _, domain := range domains {
		ws, err := dialWS(ctx, target, domain, path, true)
		if err == nil {
			return ws, nil
		}
		lastErr = err
		var handshakeErr *wsHandshakeError
		if !errors.As(err, &handshakeErr) || !handshakeErr.redirect() {
			break
		}
	}
	return nil, lastErr
}

func (s *Server) connectCloudflare(ctx context.Context, dc int, media bool) (*upstream, error) {
	domains := s.domains.forDC(dc)
	if media && s.cfg.H2Media {
		h2Ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		channel, base, err := s.h2.open(h2Ctx, dc, domains)
		cancel()
		if err == nil {
			s.domains.markActive(dc, base)
			return &upstream{kind: "HTTP/2", h2: channel}, nil
		}
		s.log(fmt.Sprintf("DC%d: HTTP/2 недоступен (%v)", dc, err))
	}
	var lastErr error
	for _, base := range domains {
		domain := "kws" + strconv.Itoa(dc) + "." + base
		for _, secure := range []bool{true, false} {
			attemptCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
			ws, err := dialWebSocket(attemptCtx, domain, domain, "/apiws", secure)
			cancel()
			if err == nil {
				s.domains.markActive(dc, base)
				return &upstream{kind: "Cloudflare", ws: ws}, nil
			}
			lastErr = err
			if ctx.Err() != nil {
				break
			}
			if secure && !isTimeoutError(err) {
				break
			}
		}
		if ctx.Err() != nil {
			break
		}
	}
	if lastErr == nil {
		lastErr = ctx.Err()
	}
	return nil, lastErr
}

func isTimeoutError(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func sendRelayInit(up *upstream, init []byte) error {
	var conn net.Conn
	if up.ws != nil {
		conn = up.ws.raw
	} else {
		conn = up.tcp
	}
	conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	err := up.Send(init)
	conn.SetWriteDeadline(time.Time{})
	return err
}

func (s *Server) bridgeH2(ctx context.Context, sess *session, h *handshake, channel *h2Channel) {
	stop := make(chan struct{})
	results := make(chan error, 2)
	go func() {
		for {
			body, err := readNativePacket(sess.reader, h.clientDecrypt, h.protoTag)
			if err != nil {
				results <- err
				return
			}
			if err := channel.Send(body); err != nil {
				results <- err
				return
			}
			s.stats.bytesUp.Add(int64(len(body)))
		}
	}()
	go func() {
		for {
			select {
			case result := <-channel.responses:
				if result.err != nil {
					results <- result.err
					return
				}
				packet, err := encodeNativeReply(result.body, h.protoTag)
				if err == nil {
					h.clientEncrypt.XORKeyStream(packet, packet)
					err = writeAll(sess.writer, packet)
				}
				channel.releaseReply(result.body)
				if err != nil {
					results <- err
					return
				}
				s.stats.bytesDown.Add(int64(len(result.body)))
			case <-stop:
				results <- nil
				return
			case <-ctx.Done():
				results <- ctx.Err()
				return
			}
		}
	}()
	<-results
	close(stop)
	channel.Close()
	sess.close()
	<-results
}

func (s *Server) bridge(ctx context.Context, sess *session, h *handshake, up *upstream) {
	stop := make(chan struct{})
	if up.ws != nil {
		go func() {
			ticker := time.NewTicker(3 * time.Minute)
			defer ticker.Stop()
			for {
				select {
				case <-ticker.C:
					if err := up.ws.Ping(); err != nil {
						up.Abort()
						return
					}
				case <-stop:
					return
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	results := make(chan error, 2)
	go func() { results <- s.clientToUpstream(sess.reader, up, h) }()
	go func() { results <- s.upstreamToClient(sess.writer, up, h) }()
	<-results
	sess.close()
	<-results
	close(stop)
}

func (s *Server) clientToUpstream(client io.Reader, up *upstream, h *handshake) error {
	buffer := make([]byte, 64*1024)
	var splitter *msgSplitter
	if up.ws != nil {
		splitter = newMsgSplitter(h.protoTag)
	}
	for {
		n, err := client.Read(buffer)
		if n > 0 {
			s.stats.bytesUp.Add(int64(n))
			plain := make([]byte, n)
			encrypted := make([]byte, n)
			h.clientDecrypt.XORKeyStream(plain, buffer[:n])
			h.telegramEncrypt.XORKeyStream(encrypted, plain)
			if splitter == nil {
				if err := up.Send(encrypted); err != nil {
					return err
				}
			} else {
				parts, splitErr := splitter.split(encrypted, plain)
				if splitErr != nil {
					return splitErr
				}
				for _, part := range parts {
					if err := up.Send(part); err != nil {
						return err
					}
				}
			}
		}
		if err != nil {
			if splitter != nil {
				for _, tail := range splitter.flush() {
					up.Send(tail)
				}
			}
			return err
		}
	}
}

func (s *Server) upstreamToClient(client io.Writer, up *upstream, h *handshake) error {
	buffer := make([]byte, 64*1024)
	for {
		data, err := up.Receive(buffer)
		if len(data) > 0 {
			s.stats.bytesDown.Add(int64(len(data)))
			plain := make([]byte, len(data))
			encrypted := make([]byte, len(data))
			h.telegramDecrypt.XORKeyStream(plain, data)
			h.clientEncrypt.XORKeyStream(encrypted, plain)
			if writeErr := writeAll(client, encrypted); writeErr != nil {
				return writeErr
			}
		}
		if err != nil {
			return err
		}
	}
}
