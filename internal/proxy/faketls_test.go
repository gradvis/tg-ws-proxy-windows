package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"testing"
	"time"
)

func TestFakeTLSKnownVector(t *testing.T) {
	hello := testFakeTLSHello(t, 1700000000, []uint16{0x1302, 0x1303}, nil)
	known, _ := hex.DecodeString("16030100820100007e03038e4183e0a4e12484b34e2b2e52a8fd06d443c75caca26a33af4350d63d60cfc720a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf00041302130301000031002b0003020304003300260024001d00200102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20")
	for i := 0; i < 32; i++ {
		known[44+i] = byte(160 + i)
	}
	if !bytes.Equal(hello, known) {
		t.Fatal("test ClientHello does not match the independent vector")
	}
	codec := testFakeTLSCodec()
	var output bytes.Buffer
	reader, _, err := codec.accept(bytes.NewReader(hello), &output, testFakeTLSSecret(), "example.org", nil)
	if err != nil {
		t.Fatal(err)
	}
	if reader == nil || output.Len() != 202 {
		t.Fatalf("invalid Fake TLS response size %d", output.Len())
	}
	expectedRandom, _ := hex.DecodeString("139dac0d34d691bb2fd32a17d0a578e1e37f443cf308106aac257824b2bfb69b")
	if !bytes.Equal(output.Bytes()[11:43], expectedRandom) {
		t.Fatalf("unexpected server random %x", output.Bytes()[11:43])
	}
	expectedDigest, _ := hex.DecodeString("943786b224a121e568d8468ae4e0c0f586c1e57cad6e6146c5c9f5930854a2e6")
	digest := sha256.Sum256(output.Bytes())
	if !bytes.Equal(digest[:], expectedDigest) {
		t.Fatalf("unexpected response digest %x", digest)
	}
}

func TestFakeTLSFramingAndPrefix(t *testing.T) {
	hello := testFakeTLSHello(t, 1700000000, []uint16{0x1302, 0x1303}, nil)
	payload := make([]byte, 65535)
	for i := range payload {
		payload[i] = byte(i * 17)
	}
	var framed bytes.Buffer
	writer := &fakeTLSRecordWriter{destination: &framed}
	if n, err := writer.Write(payload); err != nil || n != len(payload) {
		t.Fatalf("write = %d, %v", n, err)
	}
	for prefixSize := 0; prefixSize <= 5; prefixSize++ {
		codec := testFakeTLSCodec()
		wire := append(append([]byte(nil), hello[prefixSize:]...), fakeTLSRecord(0x14, []byte{1})...)
		wire = append(wire, framed.Bytes()...)
		var output bytes.Buffer
		reader, _, err := codec.accept(bytes.NewReader(wire), &output, testFakeTLSSecret(), "example.org", hello[:prefixSize])
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := io.ReadAll(reader)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(decoded, payload) {
			t.Fatal("Fake TLS payload round trip failed")
		}
	}
}

func TestFakeTLSRejectsTamperingAndReplay(t *testing.T) {
	hello := testFakeTLSHello(t, 1700000000, []uint16{0x1302, 0x1303}, nil)
	bad := append([]byte(nil), hello...)
	bad[11] ^= 1
	codec := testFakeTLSCodec()
	if _, _, err := codec.accept(bytes.NewReader(bad), io.Discard, testFakeTLSSecret(), "example.org", nil); err == nil {
		t.Fatal("unauthenticated hello was accepted")
	} else if mask, ok := err.(*fakeTLSMaskingError); !ok || mask.reason != fakeTLSAuthentication {
		t.Fatalf("unexpected rejection: %v", err)
	}
	if _, _, err := codec.accept(bytes.NewReader(hello), io.Discard, testFakeTLSSecret(), "example.org", nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := codec.accept(bytes.NewReader(hello), io.Discard, testFakeTLSSecret(), "example.org", nil); err == nil {
		t.Fatal("replay was accepted")
	} else if mask, ok := err.(*fakeTLSMaskingError); !ok || mask.reason != fakeTLSReplay {
		t.Fatalf("unexpected replay rejection: %v", err)
	}
}

func TestFakeTLSRecordBoundaries(t *testing.T) {
	for _, size := range []int{0, 1, 16383, 16384, 16385, 65535} {
		payload := make([]byte, size)
		var output bytes.Buffer
		writer := &fakeTLSRecordWriter{destination: &output}
		if _, err := writer.Write(payload); err != nil {
			t.Fatal(err)
		}
		reader := &fakeTLSRecordReader{source: bytes.NewReader(output.Bytes())}
		decoded, err := io.ReadAll(reader)
		if err != nil || !bytes.Equal(decoded, payload) {
			t.Fatalf("size %d: %v", size, err)
		}
	}
}

func testFakeTLSSecret() []byte {
	secret := make([]byte, 16)
	for i := range secret {
		secret[i] = byte(i)
	}
	return secret
}

func testFakeTLSCodec() *fakeTLSCodec {
	codec := newFakeTLSCodec()
	codec.nowSeconds = func() int64 { return 1700000000 }
	codec.monotonicMS = func() int64 { return 0 }
	codec.random = &countingReader{}
	codec.delay = func(time.Duration) {}
	codec.appDataLength = func() int { return 64 }
	return codec
}

type countingReader struct{ next int }

func (r *countingReader) Read(buffer []byte) (int, error) {
	for i := range buffer {
		buffer[i] = byte(r.next)
		r.next++
	}
	return len(buffer), nil
}

func testFakeTLSHello(t *testing.T, timestamp uint32, suites []uint16, session []byte) []byte {
	t.Helper()
	if session == nil {
		session = make([]byte, 32)
		for i := range session {
			session[i] = byte(160 + i)
		}
	}
	share := new(bytes.Buffer)
	fakeTLSWord(share, 0x001d)
	fakeTLSWord(share, 32)
	for i := 1; i <= 32; i++ {
		share.WriteByte(byte(i))
	}
	extensions := new(bytes.Buffer)
	fakeTLSWord(extensions, 0x002b)
	fakeTLSWord(extensions, 3)
	extensions.Write([]byte{2, 3, 4})
	fakeTLSWord(extensions, 0x0033)
	fakeTLSWord(extensions, 2+share.Len())
	fakeTLSWord(extensions, share.Len())
	extensions.Write(share.Bytes())
	body := new(bytes.Buffer)
	fakeTLSWord(body, 0x0303)
	body.Write(make([]byte, 32))
	body.WriteByte(byte(len(session)))
	body.Write(session)
	fakeTLSWord(body, len(suites)*2)
	for _, suite := range suites {
		fakeTLSWord(body, int(suite))
	}
	body.Write([]byte{1, 0})
	fakeTLSWord(body, extensions.Len())
	body.Write(extensions.Bytes())
	message := []byte{1, 0, byte(body.Len() >> 8), byte(body.Len())}
	message = append(message, body.Bytes()...)
	hello := fakeTLSRecord(0x16, message)
	hello[2] = 1
	random := fakeTLSHMAC(testFakeTLSSecret(), hello)
	binary.LittleEndian.PutUint32(random[28:], binary.LittleEndian.Uint32(random[28:])^timestamp)
	copy(hello[11:43], random)
	return hello
}
