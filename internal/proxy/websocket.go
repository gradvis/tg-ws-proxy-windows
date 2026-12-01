package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	wsContinuation = 0
	wsText         = 1
	wsBinary       = 2
	wsClose        = 8
	wsPing         = 9
	wsPong         = 10
)

const userAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

type wsHandshakeError struct {
	status int
}

func (e *wsHandshakeError) Error() string {
	return fmt.Sprintf("WebSocket upgrade rejected: HTTP %d", e.status)
}

func (e *wsHandshakeError) redirect() bool {
	switch e.status {
	case 301, 302, 303, 307, 308:
		return true
	}
	return false
}

type webSocket struct {
	conn      net.Conn
	raw       net.Conn
	reader    *bufio.Reader
	writeMu   sync.Mutex
	closeOnce sync.Once
	closed    atomic.Bool
}

type wsFrame struct {
	fin     bool
	opcode  byte
	payload []byte
}

func dialWebSocket(ctx context.Context, connectHost, domain, path string, secure bool) (*webSocket, error) {
	port := 443
	if !secure {
		port = 80
	}
	return dialWebSocketEndpoint(ctx, connectHost, domain, path, port, secure)
}

func dialWebSocketEndpoint(ctx context.Context, connectHost, domain, path string, port int, secure bool) (*webSocket, error) {
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(connectHost, strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	ws := &webSocket{conn: raw, raw: raw}
	fail := true
	defer func() {
		if fail {
			raw.Close()
		}
	}()
	if tcp, ok := raw.(*net.TCPConn); ok {
		tcp.SetNoDelay(true)
		tcp.SetKeepAlive(true)
	}
	if deadline, ok := ctx.Deadline(); ok {
		raw.SetDeadline(deadline)
	}
	if secure {
		tlsConn := tls.Client(raw, &tls.Config{ServerName: domain, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
		ws.conn = tlsConn
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return nil, err
		}
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(nonce[:])
	request := "GET " + path + " HTTP/1.1\r\n" +
		"Host: " + domain + "\r\n" +
		"Upgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\nSec-WebSocket-Version: 13\r\n" +
		"Sec-WebSocket-Protocol: binary\r\nUser-Agent: " + userAgent + "\r\n\r\n"
	if err := writeAll(ws.conn, []byte(request)); err != nil {
		return nil, err
	}
	ws.reader = bufio.NewReaderSize(ws.conn, 4096)
	if err := ws.readUpgrade(key); err != nil {
		return nil, err
	}
	ws.conn.SetDeadline(time.Time{})
	fail = false
	return ws, nil
}

func (ws *webSocket) readUpgrade(key string) error {
	total := 0
	statusLine, err := readHTTPLine(ws.reader, &total)
	if err != nil {
		return err
	}
	parts := strings.Fields(statusLine)
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "HTTP/") {
		return fmt.Errorf("invalid WebSocket upgrade response")
	}
	status, err := strconv.Atoi(parts[1])
	if err != nil {
		return fmt.Errorf("invalid WebSocket response status")
	}
	if status != 101 {
		return &wsHandshakeError{status: status}
	}
	headers := make(map[string][]string)
	for {
		line, err := readHTTPLine(ws.reader, &total)
		if err != nil {
			return err
		}
		if line == "" {
			break
		}
		name, value, ok := strings.Cut(line, ":")
		if ok {
			name = strings.ToLower(strings.TrimSpace(name))
			headers[name] = append(headers[name], strings.TrimSpace(value))
		}
	}
	if !hasHeaderValue(headers["upgrade"], "websocket") || !hasHeaderValue(headers["connection"], "upgrade") {
		return fmt.Errorf("invalid WebSocket upgrade headers")
	}
	digest := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	expected := base64.StdEncoding.EncodeToString(digest[:])
	valid := false
	for _, accept := range headers["sec-websocket-accept"] {
		if subtle.ConstantTimeCompare([]byte(accept), []byte(expected)) == 1 {
			valid = true
		}
	}
	if !valid {
		return fmt.Errorf("invalid WebSocket accept key")
	}
	return nil
}

func readHTTPLine(reader *bufio.Reader, total *int) (string, error) {
	line, err := reader.ReadSlice('\n')
	if err != nil {
		return "", fmt.Errorf("read WebSocket response: %w", err)
	}
	*total += len(line)
	if *total > 32*1024 {
		return "", fmt.Errorf("WebSocket response headers are too large")
	}
	return strings.TrimSuffix(strings.TrimSuffix(string(line), "\n"), "\r"), nil
}

func hasHeaderValue(values []string, wanted string) bool {
	for _, value := range values {
		for _, token := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(token), wanted) {
				return true
			}
		}
	}
	return false
}

func (ws *webSocket) Send(data []byte) error {
	return ws.sendFrame(wsBinary, data)
}

func (ws *webSocket) Ping() error {
	return ws.sendFrame(wsPing, nil)
}

func (ws *webSocket) sendFrame(opcode byte, payload []byte) error {
	if ws.closed.Load() {
		return net.ErrClosed
	}
	ws.writeMu.Lock()
	defer ws.writeMu.Unlock()
	if ws.closed.Load() {
		return net.ErrClosed
	}
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return err
	}
	headerLen := 6
	switch {
	case len(payload) >= 65536:
		headerLen = 14
	case len(payload) >= 126:
		headerLen = 8
	}
	frame := make([]byte, headerLen+len(payload))
	frame[0] = 0x80 | opcode
	switch {
	case len(payload) >= 65536:
		frame[1] = 0x80 | 127
		binary.BigEndian.PutUint64(frame[2:10], uint64(len(payload)))
		copy(frame[10:14], mask[:])
	case len(payload) >= 126:
		frame[1] = 0x80 | 126
		binary.BigEndian.PutUint16(frame[2:4], uint16(len(payload)))
		copy(frame[4:8], mask[:])
	default:
		frame[1] = 0x80 | byte(len(payload))
		copy(frame[2:6], mask[:])
	}
	body := frame[headerLen:]
	for i := range payload {
		body[i] = payload[i] ^ mask[i&3]
	}
	return writeAll(ws.conn, frame)
}

func (ws *webSocket) Receive() ([]byte, error) {
	var fragmented bytes.Buffer
	fragmentedOpcode := byte(0)
	for {
		frame, err := ws.readFrame()
		if err != nil {
			return nil, err
		}
		switch frame.opcode {
		case wsBinary, wsText:
			if fragmentedOpcode != 0 {
				return nil, fmt.Errorf("new WebSocket message before fragmented message completed")
			}
			if frame.fin {
				return frame.payload, nil
			}
			fragmentedOpcode = frame.opcode
			fragmented.Write(frame.payload)
		case wsContinuation:
			if fragmentedOpcode == 0 {
				return nil, fmt.Errorf("unexpected WebSocket continuation frame")
			}
			if fragmented.Len()+len(frame.payload) > maxPacketLen {
				return nil, fmt.Errorf("fragmented WebSocket message is too large")
			}
			fragmented.Write(frame.payload)
			if frame.fin {
				return fragmented.Bytes(), nil
			}
		case wsPing:
			if err := ws.sendFrame(wsPong, frame.payload); err != nil {
				return nil, err
			}
		case wsPong:
		case wsClose:
			payload := frame.payload
			if len(payload) > 2 {
				payload = payload[:2]
			}
			ws.sendFrame(wsClose, payload)
			return nil, io.EOF
		default:
			return nil, fmt.Errorf("unsupported WebSocket opcode %d", frame.opcode)
		}
	}
}

func (ws *webSocket) readFrame() (wsFrame, error) {
	var header [2]byte
	if _, err := io.ReadFull(ws.reader, header[:]); err != nil {
		return wsFrame{}, err
	}
	if header[0]&0x70 != 0 {
		return wsFrame{}, fmt.Errorf("unsupported WebSocket RSV bits")
	}
	if header[1]&0x80 != 0 {
		return wsFrame{}, fmt.Errorf("masked WebSocket frame from server")
	}
	fin := header[0]&0x80 != 0
	opcode := header[0] & 0x0f
	length := uint64(header[1] & 0x7f)
	if length == 126 {
		var extended [2]byte
		if _, err := io.ReadFull(ws.reader, extended[:]); err != nil {
			return wsFrame{}, err
		}
		length = uint64(binary.BigEndian.Uint16(extended[:]))
	} else if length == 127 {
		var extended [8]byte
		if _, err := io.ReadFull(ws.reader, extended[:]); err != nil {
			return wsFrame{}, err
		}
		if extended[0]&0x80 != 0 {
			return wsFrame{}, fmt.Errorf("invalid WebSocket payload length")
		}
		length = binary.BigEndian.Uint64(extended[:])
	}
	control := opcode >= wsClose
	if control && (!fin || length > 125) {
		return wsFrame{}, fmt.Errorf("invalid WebSocket control frame")
	}
	if !control && (opcode != wsContinuation && opcode != wsText && opcode != wsBinary) {
		return wsFrame{}, fmt.Errorf("unsupported WebSocket opcode %d", opcode)
	}
	if length > maxPacketLen {
		return wsFrame{}, fmt.Errorf("WebSocket frame is too large")
	}
	payload := make([]byte, int(length))
	if _, err := io.ReadFull(ws.reader, payload); err != nil {
		return wsFrame{}, err
	}
	return wsFrame{fin: fin, opcode: opcode, payload: payload}, nil
}

func (ws *webSocket) Close() error {
	var err error
	ws.closeOnce.Do(func() {
		ws.sendFrame(wsClose, nil)
		ws.closed.Store(true)
		err = ws.raw.Close()
	})
	return err
}

func (ws *webSocket) Abort() error {
	var err error
	ws.closeOnce.Do(func() {
		ws.closed.Store(true)
		err = ws.raw.Close()
	})
	return err
}

func writeAll(writer io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := writer.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}
