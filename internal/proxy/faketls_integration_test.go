package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

func TestProxyEndToEndOverFakeTLS(t *testing.T) {
	upstreamListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstreamListener.Close()
	upstreamPort := upstreamListener.Addr().(*net.TCPAddr).Port
	requestPlain := intermediateTestPacket(12, false)
	responsePlain := intermediateTestPacket(20, true)
	upstreamDone := make(chan error, 1)
	go func() { upstreamDone <- serveTestUpstream(upstreamListener, requestPlain, responsePlain) }()
	originalDial := dialWS
	dialWS = func(ctx context.Context, _, domain, path string, _ bool) (*webSocket, error) {
		return dialWebSocketEndpoint(ctx, "127.0.0.1", domain, path, upstreamPort, false)
	}
	defer func() { dialWS = originalDial }()
	cfg := Config{
		Host: "127.0.0.1", Port: 0, Secret: "000102030405060708090a0b0c0d0e0f",
		Cloudflare: true, FakeTLSDomain: "example.org",
	}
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
		t.Fatal("proxy did not start")
	}
	client, err := net.DialTimeout("tcp", address, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	client.SetDeadline(time.Now().Add(5 * time.Second))
	hello := testFakeTLSHello(t, uint32(time.Now().Unix()), []uint16{0x1302, 0x1303}, nil)
	if err := writeAll(client, hello); err != nil {
		t.Fatal(err)
	}
	rawReader := bufio.NewReader(client)
	for _, expectedType := range []byte{0x16, 0x14, 0x17} {
		header := make([]byte, 5)
		if _, err := io.ReadFull(rawReader, header); err != nil {
			t.Fatal(err)
		}
		if header[0] != expectedType {
			t.Fatalf("record type = %#x, want %#x", header[0], expectedType)
		}
		payload := make([]byte, binary.BigEndian.Uint16(header[3:]))
		if _, err := io.ReadFull(rawReader, payload); err != nil {
			t.Fatal(err)
		}
	}
	framedWriter := &fakeTLSRecordWriter{destination: client}
	framedReader := &fakeTLSRecordReader{source: rawReader}
	secret, _ := cfg.SecretBytes()
	clientCrypto := makeTestClient(t, secret, tagIntermediate, 2)
	if err := writeAll(framedWriter, clientCrypto.init); err != nil {
		t.Fatal(err)
	}
	requestWire := make([]byte, len(requestPlain))
	clientCrypto.outgoing.XORKeyStream(requestWire, requestPlain)
	if err := writeAll(framedWriter, requestWire); err != nil {
		t.Fatal(err)
	}
	responseWire := make([]byte, len(responsePlain))
	if _, err := io.ReadFull(framedReader, responseWire); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, len(responsePlain))
	clientCrypto.incoming.XORKeyStream(response, responseWire)
	if !bytes.Equal(response, responsePlain) {
		t.Fatal("Fake TLS response mismatch")
	}
	client.Close()
	if err := <-upstreamDone; err != nil {
		t.Fatal(fmt.Errorf("upstream: %w", err))
	}
	cancel()
	server.Close()
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
	stats := server.Stats()
	if stats.Total != 1 || stats.WebSocket != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}
