package proxy

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	nativeHTTPMaxPacket = 4 * 1024 * 1024
	h2ChannelMemory     = 8 * 1024 * 1024
	h2LaneMemory        = 32 * 1024 * 1024
)

type h2Pool struct {
	mu     sync.Mutex
	lanes  map[string]*h2Lane
	dial   func(ctx context.Context, network, address string) (net.Conn, error)
	closed bool
}

type h2Lane struct {
	host      string
	client    *http.Client
	transport *http.Transport
	ready     chan struct{}
	err       error
	slots     chan struct{}
	uploads   h2Budget
	replies   h2Budget
}

type h2Channel struct {
	lane      *h2Lane
	ctx       context.Context
	cancel    context.CancelFunc
	slots     chan struct{}
	responses chan h2Result
	uploads   h2Budget
	replies   h2Budget
	wg        sync.WaitGroup
	closeOnce sync.Once
}

type h2Result struct {
	body     []byte
	err      error
	reserved bool
}

type h2Budget struct {
	used  atomic.Int64
	limit int64
}

func newH2Pool() *h2Pool {
	return &h2Pool{lanes: make(map[string]*h2Lane)}
}

func (p *h2Pool) open(ctx context.Context, dc int, domains []string) (*h2Channel, string, error) {
	var lastErr error
	for _, base := range domains {
		host := "kws" + strconv.Itoa(dc) + "." + base
		lane, created, err := p.lane(ctx, host)
		if err == nil {
			return newH2Channel(lane), base, nil
		}
		lastErr = err
		if created {
			continue
		}
		if ctx.Err() != nil {
			break
		}
	}
	if lastErr == nil {
		lastErr = ctx.Err()
	}
	if lastErr == nil {
		lastErr = errors.New("HTTP/2 route unavailable")
	}
	return nil, "", lastErr
}

func (p *h2Pool) lane(ctx context.Context, host string) (*h2Lane, bool, error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, false, errors.New("HTTP/2 pool is closed")
	}
	lane := p.lanes[host]
	created := false
	if lane == nil {
		lane = p.newLane(host)
		p.lanes[host] = lane
		created = true
	}
	p.mu.Unlock()
	if created {
		err := lane.preflight(ctx)
		p.mu.Lock()
		lane.err = err
		if err != nil && p.lanes[host] == lane {
			delete(p.lanes, host)
		}
		close(lane.ready)
		p.mu.Unlock()
		if err != nil {
			lane.transport.CloseIdleConnections()
			return nil, true, err
		}
	} else {
		select {
		case <-lane.ready:
		case <-ctx.Done():
			return nil, false, ctx.Err()
		}
		if lane.err != nil {
			return nil, false, lane.err
		}
	}
	return lane, created, nil
}

func (p *h2Pool) newLane(host string) *h2Lane {
	dial := p.dial
	if dial == nil {
		dialer := &net.Dialer{}
		dial = dialer.DialContext
	}
	transport := &http.Transport{
		DialContext:       dial,
		ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{
			ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12,
		},
		MaxIdleConns: 1, MaxIdleConnsPerHost: 1, MaxConnsPerHost: 1,
		IdleConnTimeout: 2 * time.Minute, TLSHandshakeTimeout: 8 * time.Second,
		ResponseHeaderTimeout: 65 * time.Second, ExpectContinueTimeout: time.Second,
	}
	lane := &h2Lane{
		host: host, transport: transport, ready: make(chan struct{}), slots: make(chan struct{}, 64),
	}
	lane.uploads.limit = h2LaneMemory
	lane.replies.limit = h2LaneMemory
	lane.client = &http.Client{
		Transport: transport, Timeout: 65 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
	}
	return lane
}

func (lane *h2Lane) preflight(ctx context.Context) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodHead, "https://"+lane.host+"/api", nil)
	if err != nil {
		return err
	}
	response, err := lane.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	if response.ProtoMajor != 2 {
		return errors.New("HTTP/2 preflight was downgraded")
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 || response.StatusCode == 405 || response.StatusCode == 501 {
		return nil
	}
	return fmt.Errorf("HTTP/2 preflight returned %d", response.StatusCode)
}

func (p *h2Pool) Close() {
	p.mu.Lock()
	lanes := make([]*h2Lane, 0, len(p.lanes))
	for _, lane := range p.lanes {
		lanes = append(lanes, lane)
	}
	p.lanes = make(map[string]*h2Lane)
	p.closed = true
	p.mu.Unlock()
	for _, lane := range lanes {
		lane.transport.CloseIdleConnections()
	}
}

func newH2Channel(lane *h2Lane) *h2Channel {
	ctx, cancel := context.WithCancel(context.Background())
	channel := &h2Channel{
		lane: lane, ctx: ctx, cancel: cancel,
		slots: make(chan struct{}, 8), responses: make(chan h2Result, 8),
	}
	channel.uploads.limit = h2ChannelMemory
	channel.replies.limit = h2ChannelMemory
	return channel
}

func (channel *h2Channel) Send(body []byte) error {
	if len(body) == 0 || len(body)%4 != 0 || len(body) > nativeHTTPMaxPacket {
		return errors.New("invalid native MTProto packet")
	}
	select {
	case channel.slots <- struct{}{}:
	case <-channel.ctx.Done():
		return channel.ctx.Err()
	}
	releaseChannelSlot := true
	defer func() {
		if releaseChannelSlot {
			<-channel.slots
		}
	}()
	select {
	case channel.lane.slots <- struct{}{}:
	case <-channel.ctx.Done():
		return channel.ctx.Err()
	}
	releaseLaneSlot := true
	defer func() {
		if releaseLaneSlot {
			<-channel.lane.slots
		}
	}()
	if !channel.uploads.reserve(int64(len(body))) {
		return errors.New("HTTP/2 upload buffer limit")
	}
	if !channel.lane.uploads.reserve(int64(len(body))) {
		channel.uploads.release(int64(len(body)))
		return errors.New("HTTP/2 upload buffer limit")
	}
	channel.wg.Add(1)
	go channel.execute(body)
	releaseChannelSlot = false
	releaseLaneSlot = false
	return nil
}

func (channel *h2Channel) execute(body []byte) {
	defer channel.wg.Done()
	defer func() { <-channel.slots }()
	defer func() { <-channel.lane.slots }()
	defer channel.uploads.release(int64(len(body)))
	defer channel.lane.uploads.release(int64(len(body)))
	reply, err := channel.lane.post(channel.ctx, body)
	if err != nil {
		channel.deliver(h2Result{err: err})
		return
	}
	if len(reply) == 0 {
		return
	}
	if !channel.replies.reserve(int64(len(reply))) {
		channel.deliver(h2Result{err: errors.New("HTTP/2 response buffer limit")})
		return
	}
	if !channel.lane.replies.reserve(int64(len(reply))) {
		channel.replies.release(int64(len(reply)))
		channel.deliver(h2Result{err: errors.New("HTTP/2 response buffer limit")})
		return
	}
	channel.deliver(h2Result{body: reply, reserved: true})
}

func (channel *h2Channel) deliver(result h2Result) {
	select {
	case channel.responses <- result:
		return
	case <-channel.ctx.Done():
	}
	if result.reserved {
		channel.replies.release(int64(len(result.body)))
		channel.lane.replies.release(int64(len(result.body)))
	}
}

func (channel *h2Channel) releaseReply(body []byte) {
	channel.replies.release(int64(len(body)))
	channel.lane.replies.release(int64(len(body)))
}

func (channel *h2Channel) Close() {
	channel.closeOnce.Do(channel.cancel)
}

func (lane *h2Lane) post(ctx context.Context, body []byte) ([]byte, error) {
	requestCtx, cancel := context.WithTimeout(ctx, 65*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(requestCtx, http.MethodPost, "https://"+lane.host+"/api", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/octet-stream")
	request.Header.Set("Accept-Encoding", "identity")
	response, err := lane.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.ProtoMajor != 2 {
		return nil, errors.New("HTTP/2 response was downgraded")
	}
	if response.StatusCode == 403 || response.StatusCode == 404 || response.StatusCode == 429 || response.StatusCode == 444 {
		reply := make([]byte, 4)
		binary.LittleEndian.PutUint32(reply, uint32(int32(-response.StatusCode)))
		return reply, nil
	}
	if response.StatusCode != 200 || strings.Contains(strings.ToLower(response.Header.Get("Content-Type")), "text/html") {
		return nil, fmt.Errorf("invalid HTTP/2 response status %d", response.StatusCode)
	}
	if response.ContentLength > nativeHTTPMaxPacket {
		return nil, errors.New("oversized HTTP/2 response")
	}
	reply, err := io.ReadAll(io.LimitReader(response.Body, nativeHTTPMaxPacket+1))
	if err != nil {
		return nil, err
	}
	if len(reply) > nativeHTTPMaxPacket || response.ContentLength >= 0 && response.ContentLength != int64(len(reply)) {
		return nil, errors.New("incomplete HTTP/2 response")
	}
	if len(reply)%4 != 0 {
		return nil, errors.New("unaligned HTTP/2 response")
	}
	return reply, nil
}

func (budget *h2Budget) reserve(bytes int64) bool {
	if bytes < 0 || bytes > budget.limit {
		return false
	}
	for {
		used := budget.used.Load()
		if used+bytes > budget.limit {
			return false
		}
		if budget.used.CompareAndSwap(used, used+bytes) {
			return true
		}
	}
}

func (budget *h2Budget) release(bytes int64) {
	if bytes > 0 {
		budget.used.Add(-bytes)
	}
}

func readNativePacket(reader io.Reader, decrypt cipher.Stream, tag uint32) ([]byte, error) {
	read := func(size int) ([]byte, error) {
		data := make([]byte, size)
		if _, err := io.ReadFull(reader, data); err != nil {
			return nil, err
		}
		decrypt.XORKeyStream(data, data)
		return data, nil
	}
	length := 0
	if tag == tagAbridged {
		first, err := read(1)
		if err != nil {
			return nil, err
		}
		words := int(first[0] & 0x7f)
		if first[0]&0x7f == 0x7f {
			rest, err := read(3)
			if err != nil {
				return nil, err
			}
			words = int(rest[0]) | int(rest[1])<<8 | int(rest[2])<<16
		}
		length = words * 4
	} else {
		header, err := read(4)
		if err != nil {
			return nil, err
		}
		length = int(binary.LittleEndian.Uint32(header) & 0x7fffffff)
	}
	limit := nativeHTTPMaxPacket
	if tag == tagPaddedIntermediate {
		limit += 256
	}
	if length < 24 || length > limit {
		return nil, errors.New("invalid native MTProto packet length")
	}
	body, err := read(length)
	if err != nil {
		return nil, err
	}
	if tag == tagPaddedIntermediate {
		plain := true
		for _, value := range body[:8] {
			plain = plain && value == 0
		}
		packetLength := 24 + (length-24)/16*16
		if plain {
			if len(body) < 20 {
				return nil, errors.New("truncated native MTProto packet")
			}
			packetLength = 20 + int(binary.LittleEndian.Uint32(body[16:20]))
		}
		maximumPadding := 15
		if plain {
			maximumPadding = 256
		}
		if packetLength < 24 || packetLength > length || length-packetLength > maximumPadding {
			return nil, errors.New("invalid padded MTProto packet")
		}
		body = body[:packetLength]
	}
	if len(body)%4 != 0 || len(body) > nativeHTTPMaxPacket {
		return nil, errors.New("invalid native MTProto body")
	}
	return body, nil
}

func encodeNativeReply(body []byte, tag uint32) ([]byte, error) {
	if len(body) == 0 || len(body)%4 != 0 || len(body) > nativeHTTPMaxPacket {
		return nil, errors.New("invalid native MTProto response")
	}
	if tag != tagAbridged {
		result := make([]byte, 4+len(body))
		binary.LittleEndian.PutUint32(result, uint32(len(body)))
		copy(result[4:], body)
		return result, nil
	}
	words := len(body) / 4
	var header []byte
	if words < 127 {
		header = []byte{byte(words)}
	} else {
		header = []byte{127, byte(words), byte(words >> 8), byte(words >> 16)}
	}
	return append(header, body...), nil
}
