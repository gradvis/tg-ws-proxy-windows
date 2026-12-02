package proxy

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func TestLiveTelegram(t *testing.T) {
	if os.Getenv("TG_WSPROXY_LIVE") != "1" {
		t.Skip("set TG_WSPROXY_LIVE=1 to contact Telegram")
	}
	cfg := Config{Host: "127.0.0.1", Port: 0, Secret: "00112233445566778899aabbccddeeff", Cloudflare: true}
	route := os.Getenv("TG_WSPROXY_ROUTE")
	originalDial := dialWS
	defer func() { dialWS = originalDial }()
	switch route {
	case "cloudflare", "h2":
		dialWS = func(ctx context.Context, host, domain, path string, secure bool) (*webSocket, error) {
			if strings.HasSuffix(domain, ".web.telegram.org") {
				return nil, fmt.Errorf("direct WebSocket disabled by test")
			}
			return originalDial(ctx, host, domain, path, secure)
		}
		if route == "h2" {
			cfg.H2Media = true
		}
	case "tcp":
		cfg.Cloudflare = false
		dialWS = func(context.Context, string, string, string, bool) (*webSocket, error) {
			return nil, fmt.Errorf("WebSocket disabled by test")
		}
	}
	server := NewServer(cfg, func(message string) { t.Log(message) })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- server.Run(ctx) }()
	defer func() {
		cancel()
		server.Close()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	var address string
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		if addr := server.Addr(); addr != nil {
			address = addr.String()
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if address == "" {
		t.Fatal("proxy did not start")
	}
	secret, _ := cfg.SecretBytes()
	clientCrypto := makeTestClient(t, secret, tagIntermediate, 2)
	if route == "h2" {
		clientCrypto = makeTestClient(t, secret, tagIntermediate, -2)
	}
	client, err := net.DialTimeout("tcp", address, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.SetDeadline(time.Now().Add(45 * time.Second))
	if err := writeAll(client, clientCrypto.init); err != nil {
		t.Fatal(err)
	}
	request := liveRequestPQ(t)
	wire := make([]byte, len(request))
	clientCrypto.outgoing.XORKeyStream(wire, request)
	if err := writeAll(client, wire); err != nil {
		t.Fatal(err)
	}
	headerWire := make([]byte, 4)
	if _, err := io.ReadFull(client, headerWire); err != nil {
		t.Fatal(err)
	}
	header := make([]byte, 4)
	clientCrypto.incoming.XORKeyStream(header, headerWire)
	length := int(binary.LittleEndian.Uint32(header) & 0x7fffffff)
	if length < 20 || length > 1024*1024 {
		t.Fatalf("invalid Telegram response length %d", length)
	}
	bodyWire := make([]byte, length)
	if _, err := io.ReadFull(client, bodyWire); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, length)
	clientCrypto.incoming.XORKeyStream(body, bodyWire)
	messageLength := int(binary.LittleEndian.Uint32(body[16:20]))
	if messageLength < 4 || messageLength > len(body)-20 {
		t.Fatalf("invalid Telegram message length %d", messageLength)
	}
	constructor := binary.LittleEndian.Uint32(body[20:24])
	stats := server.Stats()
	t.Logf("Telegram response: %d bytes, constructor %#08x, routes: %+v", length, constructor, stats)
	switch route {
	case "cloudflare", "h2":
		if stats.Cloudflare != 1 {
			t.Fatalf("Cloudflare route was not used: %+v", stats)
		}
	case "tcp":
		if stats.TCP != 1 {
			t.Fatalf("TCP route was not used: %+v", stats)
		}
	default:
		if stats.WebSocket != 1 {
			t.Fatalf("direct WebSocket route was not used: %+v", stats)
		}
	}
}

func liveRequestPQ(t *testing.T) []byte {
	t.Helper()
	packet := make([]byte, 44)
	binary.LittleEndian.PutUint32(packet[0:4], 40)
	binary.LittleEndian.PutUint64(packet[12:20], uint64(time.Now().Unix())<<32)
	binary.LittleEndian.PutUint32(packet[20:24], 20)
	binary.LittleEndian.PutUint32(packet[24:28], 0xbe7e8ef1)
	if _, err := rand.Read(packet[28:44]); err != nil {
		t.Fatal(fmt.Errorf("nonce: %w", err))
	}
	return packet
}
