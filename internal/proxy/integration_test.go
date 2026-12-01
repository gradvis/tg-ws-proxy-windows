package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestProxyEndToEndOverWebSocket(t *testing.T) {
	upstreamListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstreamListener.Close()
	upstreamPort := upstreamListener.Addr().(*net.TCPAddr).Port
	upstreamDone := make(chan error, 1)
	requestPlain := intermediateTestPacket(12, false)
	responsePlain := intermediateTestPacket(20, true)
	go func() {
		upstreamDone <- serveTestUpstream(upstreamListener, requestPlain, responsePlain)
	}()

	originalDial := dialWS
	dialWS = func(ctx context.Context, _, domain, path string, _ bool) (*webSocket, error) {
		return dialWebSocketEndpoint(ctx, "127.0.0.1", domain, path, upstreamPort, false)
	}
	defer func() { dialWS = originalDial }()

	cfg := Config{Host: "127.0.0.1", Port: 0, Secret: "00112233445566778899aabbccddeeff", Cloudflare: true}
	server := NewServer(cfg, func(message string) { t.Log(message) })
	ctx, cancel := context.WithCancel(context.Background())
	serverDone := make(chan error, 1)
	go func() { serverDone <- server.Run(ctx) }()
	var address string
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		if addr := server.Addr(); addr != nil {
			address = addr.String()
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if address == "" {
		cancel()
		t.Fatal("proxy did not start")
	}

	secret, _ := cfg.SecretBytes()
	clientCrypto := makeTestClient(t, secret, tagIntermediate, 2)
	client, err := net.DialTimeout("tcp", address, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	client.SetDeadline(time.Now().Add(5 * time.Second))
	if err := writeAll(client, clientCrypto.init); err != nil {
		t.Fatal(err)
	}
	requestWire := make([]byte, len(requestPlain))
	clientCrypto.outgoing.XORKeyStream(requestWire, requestPlain)
	if err := writeAll(client, requestWire); err != nil {
		t.Fatal(err)
	}
	responseWire := make([]byte, len(responsePlain))
	if _, err := io.ReadFull(client, responseWire); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, len(responsePlain))
	clientCrypto.incoming.XORKeyStream(response, responseWire)
	if !bytes.Equal(response, responsePlain) {
		t.Fatalf("response %v, want %v", response, responsePlain)
	}
	client.Close()
	if err := <-upstreamDone; err != nil {
		t.Fatal(err)
	}
	cancel()
	server.Close()
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
	stats := server.Stats()
	if stats.Total != 1 || stats.WebSocket != 1 || stats.BytesUp != int64(len(requestPlain)) || stats.BytesDown != int64(len(responsePlain)) {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func serveTestUpstream(listener net.Listener, requestPlain, responsePlain []byte) error {
	conn, err := listener.Accept()
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	reader := bufio.NewReader(conn)
	key := ""
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return err
		}
		if strings.HasPrefix(strings.ToLower(line), "sec-websocket-key:") {
			key = strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
		}
		if line == "\r\n" {
			break
		}
	}
	digest := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	accept := base64.StdEncoding.EncodeToString(digest[:])
	if _, err := fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept); err != nil {
		return err
	}
	relayInit, err := readTestClientFrame(reader)
	if err != nil {
		return err
	}
	if len(relayInit) != handshakeLen {
		return fmt.Errorf("relay init length %d", len(relayInit))
	}
	decoded := make([]byte, handshakeLen)
	newCTR(relayInit[8:40], relayInit[40:56]).XORKeyStream(decoded, relayInit)
	if binary.LittleEndian.Uint32(decoded[56:60]) != tagIntermediate || int16(binary.LittleEndian.Uint16(decoded[60:62])) != 2 {
		return fmt.Errorf("incorrect relay init")
	}
	relayDecrypt := newCTR(relayInit[8:40], relayInit[40:56])
	relayDecrypt.XORKeyStream(make([]byte, handshakeLen), make([]byte, handshakeLen))
	reversed := reverse(relayInit[8:56])
	relayEncrypt := newCTR(reversed[:32], reversed[32:])
	requestWire, err := readTestClientFrame(reader)
	if err != nil {
		return err
	}
	request := make([]byte, len(requestWire))
	relayDecrypt.XORKeyStream(request, requestWire)
	if !bytes.Equal(request, requestPlain) {
		return fmt.Errorf("upstream request %v, want %v", request, requestPlain)
	}
	responseWire := make([]byte, len(responsePlain))
	relayEncrypt.XORKeyStream(responseWire, responsePlain)
	return writeServerBinaryFrame(conn, responseWire)
}

func readTestClientFrame(reader io.Reader) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, err
	}
	if header[0] != 0x82 || header[1]&0x80 == 0 {
		return nil, fmt.Errorf("not a masked binary frame")
	}
	length := uint64(header[1] & 0x7f)
	if length == 126 {
		var extended [2]byte
		if _, err := io.ReadFull(reader, extended[:]); err != nil {
			return nil, err
		}
		length = uint64(binary.BigEndian.Uint16(extended[:]))
	} else if length == 127 {
		var extended [8]byte
		if _, err := io.ReadFull(reader, extended[:]); err != nil {
			return nil, err
		}
		length = binary.BigEndian.Uint64(extended[:])
	}
	var mask [4]byte
	if _, err := io.ReadFull(reader, mask[:]); err != nil {
		return nil, err
	}
	payload := make([]byte, int(length))
	if _, err := io.ReadFull(reader, payload); err != nil {
		return nil, err
	}
	for i := range payload {
		payload[i] ^= mask[i&3]
	}
	return payload, nil
}

func writeServerBinaryFrame(writer io.Writer, payload []byte) error {
	header := []byte{0x82}
	switch {
	case len(payload) < 126:
		header = append(header, byte(len(payload)))
	case len(payload) < 65536:
		header = append(header, 126, byte(len(payload)>>8), byte(len(payload)))
	default:
		header = append(header, 127)
		var length [8]byte
		binary.BigEndian.PutUint64(length[:], uint64(len(payload)))
		header = append(header, length[:]...)
	}
	return writeAll(writer, append(header, payload...))
}

func TestProxyEndToEndOverTCP(t *testing.T) {
	upstreamListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstreamListener.Close()
	requestPlain := intermediateTestPacket(12, false)
	responsePlain := intermediateTestPacket(20, true)
	upstreamDone := make(chan error, 1)
	go func() {
		upstreamDone <- serveTestTCPUpstream(upstreamListener, requestPlain, responsePlain)
	}()

	originalWS, originalTCP := dialWS, dialTCP
	dialWS = func(context.Context, string, string, string, bool) (*webSocket, error) {
		return nil, fmt.Errorf("WebSocket disabled by test")
	}
	dialTCP = func(ctx context.Context, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", upstreamListener.Addr().String())
	}
	defer func() { dialWS, dialTCP = originalWS, originalTCP }()

	cfg := Config{Host: "127.0.0.1", Port: 0, Secret: "00112233445566778899aabbccddeeff", Cloudflare: false}
	server := NewServer(cfg, func(message string) { t.Log(message) })
	ctx, cancel := context.WithCancel(context.Background())
	serverDone := make(chan error, 1)
	go func() { serverDone <- server.Run(ctx) }()
	var address string
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		if addr := server.Addr(); addr != nil {
			address = addr.String()
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if address == "" {
		cancel()
		t.Fatal("proxy did not start")
	}
	secret, _ := cfg.SecretBytes()
	clientCrypto := makeTestClient(t, secret, tagIntermediate, 2)
	client, err := net.DialTimeout("tcp", address, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	client.SetDeadline(time.Now().Add(5 * time.Second))
	if err := writeAll(client, clientCrypto.init); err != nil {
		t.Fatal(err)
	}
	requestWire := make([]byte, len(requestPlain))
	clientCrypto.outgoing.XORKeyStream(requestWire, requestPlain)
	if err := writeAll(client, requestWire); err != nil {
		t.Fatal(err)
	}
	responseWire := make([]byte, len(responsePlain))
	if _, err := io.ReadFull(client, responseWire); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, len(responsePlain))
	clientCrypto.incoming.XORKeyStream(response, responseWire)
	if !bytes.Equal(response, responsePlain) {
		t.Fatalf("response %v, want %v", response, responsePlain)
	}
	client.Close()
	if err := <-upstreamDone; err != nil {
		t.Fatal(err)
	}
	cancel()
	server.Close()
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
	stats := server.Stats()
	if stats.Total != 1 || stats.TCP != 1 || stats.BytesUp != int64(len(requestPlain)) || stats.BytesDown != int64(len(responsePlain)) {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func serveTestTCPUpstream(listener net.Listener, requestPlain, responsePlain []byte) error {
	conn, err := listener.Accept()
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	relayInit := make([]byte, handshakeLen)
	if _, err := io.ReadFull(conn, relayInit); err != nil {
		return err
	}
	decoded := make([]byte, handshakeLen)
	newCTR(relayInit[8:40], relayInit[40:56]).XORKeyStream(decoded, relayInit)
	if binary.LittleEndian.Uint32(decoded[56:60]) != tagIntermediate || int16(binary.LittleEndian.Uint16(decoded[60:62])) != 2 {
		return fmt.Errorf("incorrect relay init")
	}
	relayDecrypt := newCTR(relayInit[8:40], relayInit[40:56])
	relayDecrypt.XORKeyStream(make([]byte, handshakeLen), make([]byte, handshakeLen))
	requestWire := make([]byte, len(requestPlain))
	if _, err := io.ReadFull(conn, requestWire); err != nil {
		return err
	}
	request := make([]byte, len(requestWire))
	relayDecrypt.XORKeyStream(request, requestWire)
	if !bytes.Equal(request, requestPlain) {
		return fmt.Errorf("upstream request %v, want %v", request, requestPlain)
	}
	reversed := reverse(relayInit[8:56])
	relayEncrypt := newCTR(reversed[:32], reversed[32:])
	responseWire := make([]byte, len(responsePlain))
	relayEncrypt.XORKeyStream(responseWire, responsePlain)
	return writeAll(conn, responseWire)
}
