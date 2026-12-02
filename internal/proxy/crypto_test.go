package proxy

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"testing"
)

type testClient struct {
	init     []byte
	outgoing interface{ XORKeyStream(dst, src []byte) }
	incoming interface{ XORKeyStream(dst, src []byte) }
}

func makeTestClient(t *testing.T, secret []byte, tag uint32, dc int16) testClient {
	t.Helper()
	for {
		init := make([]byte, handshakeLen)
		if _, err := rand.Read(init); err != nil {
			t.Fatal(err)
		}
		if !validInitialBytes(init) {
			continue
		}
		var tail [8]byte
		binary.LittleEndian.PutUint32(tail[:4], tag)
		binary.LittleEndian.PutUint16(tail[4:6], uint16(dc))
		rand.Read(tail[6:])
		keyIV := init[8:56]
		encrypted := make([]byte, handshakeLen)
		newCTR(deriveKey(keyIV[:32], secret), keyIV[32:]).XORKeyStream(encrypted, init)
		for i := range tail {
			init[56+i] = tail[i] ^ encrypted[56+i] ^ init[56+i]
		}
		outgoing := newCTR(deriveKey(keyIV[:32], secret), keyIV[32:])
		outgoing.XORKeyStream(make([]byte, handshakeLen), make([]byte, handshakeLen))
		reversed := reverse(keyIV)
		incoming := newCTR(deriveKey(reversed[:32], secret), reversed[32:])
		return testClient{init: init, outgoing: outgoing, incoming: incoming}
	}
}

func TestHandshakeAndReencryptionRoundTrip(t *testing.T) {
	secret := []byte("0123456789abcdef")
	for _, tag := range []uint32{tagAbridged, tagIntermediate, tagPaddedIntermediate} {
		for _, dc := range []int16{2, -2, 10002, -10002} {
			client := makeTestClient(t, secret, tag, dc)
			h, err := parseHandshake(client.init, secret)
			if err != nil {
				t.Fatalf("tag=%x dc=%d: %v", tag, dc, err)
			}
			if h.protoTag != tag || h.dc != dc {
				t.Fatalf("got tag=%x dc=%d", h.protoTag, h.dc)
			}
			if err := h.prepareRelay(); err != nil {
				t.Fatal(err)
			}
			decodedRelay := make([]byte, handshakeLen)
			newCTR(h.relayInit[8:40], h.relayInit[40:56]).XORKeyStream(decodedRelay, h.relayInit)
			if got := binary.LittleEndian.Uint32(decodedRelay[56:60]); got != tag {
				t.Fatalf("relay tag=%x, want %x", got, tag)
			}
			wantRelayDC := dc
			if dc >= 10000 {
				wantRelayDC -= 10000
			} else if dc <= -10000 {
				wantRelayDC += 10000
			}
			if got := int16(binary.LittleEndian.Uint16(decodedRelay[60:62])); got != wantRelayDC {
				t.Fatalf("relay dc=%d, want %d", got, wantRelayDC)
			}

			plainUp := []byte("client to telegram")
			clientWire := make([]byte, len(plainUp))
			client.outgoing.XORKeyStream(clientWire, plainUp)
			proxyPlain := make([]byte, len(plainUp))
			h.clientDecrypt.XORKeyStream(proxyPlain, clientWire)
			relayWire := make([]byte, len(plainUp))
			h.telegramEncrypt.XORKeyStream(relayWire, proxyPlain)
			relayPlain := make([]byte, len(plainUp))
			serverUp := newCTR(h.relayInit[8:40], h.relayInit[40:56])
			serverUp.XORKeyStream(make([]byte, handshakeLen), make([]byte, handshakeLen))
			serverUp.XORKeyStream(relayPlain, relayWire)
			if !bytes.Equal(relayPlain, plainUp) {
				t.Fatalf("upstream round trip: %q != %q", relayPlain, plainUp)
			}

			plainDown := []byte("telegram to client")
			relayDownWire := make([]byte, len(plainDown))
			reversed := reverse(h.relayInit[8:56])
			newCTR(reversed[:32], reversed[32:]).XORKeyStream(relayDownWire, plainDown)
			proxyDownPlain := make([]byte, len(plainDown))
			h.telegramDecrypt.XORKeyStream(proxyDownPlain, relayDownWire)
			clientDownWire := make([]byte, len(plainDown))
			h.clientEncrypt.XORKeyStream(clientDownWire, proxyDownPlain)
			clientDownPlain := make([]byte, len(plainDown))
			client.incoming.XORKeyStream(clientDownPlain, clientDownWire)
			if !bytes.Equal(clientDownPlain, plainDown) {
				t.Fatalf("downstream round trip: %q != %q", clientDownPlain, plainDown)
			}
		}
	}
}

func TestHandshakeRejectsWrongSecretAndTag(t *testing.T) {
	secret := []byte("0123456789abcdef")
	client := makeTestClient(t, secret, tagIntermediate, 2)
	if _, err := parseHandshake(client.init, []byte("fedcba9876543210")); err == nil {
		t.Fatal("wrong secret was accepted")
	}
	client = makeTestClient(t, secret, 0x12345678, 2)
	if _, err := parseHandshake(client.init, secret); err == nil {
		t.Fatal("unknown protocol tag was accepted")
	}
}

func TestConfigPersistenceAndLink(t *testing.T) {
	t.Setenv("APPDATA", t.TempDir())
	t.Setenv("ProgramData", t.TempDir())
	cfg := Config{Host: "127.0.0.1", Port: 1443, Secret: "00112233445566778899aabbccddeeff", Cloudflare: true}
	if err := SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if err := SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if loaded != cfg {
		t.Fatalf("loaded %+v, want %+v", loaded, cfg)
	}
	want := "https://t.me/proxy?port=1443&secret=dd00112233445566778899aabbccddeeff&server=127.0.0.1"
	if got := cfg.ProxyLink(); got != want {
		t.Fatalf("link %q, want %q", got, want)
	}
	cfg.FakeTLSDomain = "example.org"
	want = "https://t.me/proxy?port=1443&secret=ee00112233445566778899aabbccddeeff6578616d706c652e6f7267&server=127.0.0.1"
	if got := cfg.ProxyLink(); got != want {
		t.Fatalf("Fake TLS link %q, want %q", got, want)
	}
	for _, domain := range []string{"https://example.org", "example.org:443", "example.org/path", "example_org"} {
		cfg.FakeTLSDomain = domain
		if err := cfg.Validate(); err == nil {
			t.Fatalf("invalid Fake TLS domain %q was accepted", domain)
		}
	}
}
