package proxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestH2PoolUsesHTTP2(t *testing.T) {
	requestBody := make([]byte, 24)
	responseBody := make([]byte, 20)
	binary.LittleEndian.PutUint32(requestBody[8:12], 42)
	var posts atomic.Int32
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.ProtoMajor != 2 || request.URL.Path != "/api" {
			t.Errorf("request = %s %s", request.Proto, request.URL.Path)
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		if request.Method == http.MethodHead {
			writer.WriteHeader(http.StatusOK)
			return
		}
		body, err := io.ReadAll(request.Body)
		if err != nil || !bytes.Equal(body, requestBody) {
			t.Errorf("POST body = %v, %v", body, err)
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		posts.Add(1)
		writer.Header().Set("Content-Type", "application/octet-stream")
		_, _ = writer.Write(responseBody)
	}))
	upstream.EnableHTTP2 = true
	upstream.StartTLS()
	defer upstream.Close()
	pool := newH2Pool()
	pool.dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", upstream.Listener.Addr().String())
	}
	defer pool.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	channel, domain, err := pool.open(ctx, 203, []string{"example.test"})
	if err != nil {
		t.Fatal(err)
	}
	defer channel.Close()
	if domain != "example.test" {
		t.Fatalf("domain = %q", domain)
	}
	if err := channel.Send(requestBody); err != nil {
		t.Fatal(err)
	}
	select {
	case result := <-channel.responses:
		if result.err != nil || !bytes.Equal(result.body, responseBody) {
			t.Fatalf("result = %+v", result)
		}
		channel.releaseReply(result.body)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if posts.Load() != 1 {
		t.Fatalf("POST requests = %d", posts.Load())
	}
}

func TestNativeHTTPFraming(t *testing.T) {
	body := make([]byte, 24)
	body[0] = 1
	binary.LittleEndian.PutUint32(body[8:12], 77)
	for _, tag := range []uint32{tagAbridged, tagIntermediate, tagPaddedIntermediate} {
		packet, err := encodeNativeReply(body, tag)
		if err != nil {
			t.Fatal(err)
		}
		if tag == tagPaddedIntermediate {
			packet = append(packet, make([]byte, 15)...)
			binary.LittleEndian.PutUint32(packet[:4], uint32(len(body)+15))
		}
		key := make([]byte, 32)
		iv := make([]byte, 16)
		encrypt := newCTR(key, iv)
		encrypt.XORKeyStream(packet, packet)
		decoded, err := readNativePacket(bytes.NewReader(packet), newCTR(key, iv), tag)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(decoded, body) {
			t.Fatalf("tag %#x: body mismatch", tag)
		}
	}
}

func TestProxyEndToEndOverH2(t *testing.T) {
	requestPlain := intermediateTestPacket(24, false)
	responsePlain := intermediateTestPacket(20, false)
	var posts atomic.Int32
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodHead {
			writer.WriteHeader(http.StatusOK)
			return
		}
		body, err := io.ReadAll(request.Body)
		if request.ProtoMajor != 2 || err != nil || !bytes.Equal(body, requestPlain[4:]) {
			t.Errorf("invalid native POST: %s %v", request.Proto, err)
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		posts.Add(1)
		writer.Header().Set("Content-Type", "application/octet-stream")
		_, _ = writer.Write(responsePlain[4:])
	}))
	upstream.EnableHTTP2 = true
	upstream.StartTLS()
	defer upstream.Close()

	originalDial := dialWS
	dialWS = func(context.Context, string, string, string, bool) (*webSocket, error) {
		return nil, fmt.Errorf("WebSocket disabled by test")
	}
	defer func() { dialWS = originalDial }()
	cfg := Config{Host: "127.0.0.1", Port: 0, Secret: "00112233445566778899aabbccddeeff", Cloudflare: true, H2Media: true}
	server := NewServer(cfg, func(message string) { t.Log(message) })
	server.h2.dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", upstream.Listener.Addr().String())
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- server.Run(ctx) }()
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
	clientCrypto := makeTestClient(t, secret, tagIntermediate, -2)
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
		t.Fatal("H2 response mismatch")
	}
	client.Close()
	cancel()
	server.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	stats := server.Stats()
	if stats.Cloudflare != 1 || stats.BytesUp != 24 || stats.BytesDown != 20 || posts.Load() != 1 {
		t.Fatalf("stats = %+v, posts = %d", stats, posts.Load())
	}
}
