package proxy

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

const (
	fakeTLSMaxPayload     = 16384
	fakeTLSRandomOffset   = 11
	fakeTLSRandomLength   = 32
	fakeTLSTimeTolerance  = 120
	fakeTLSReplayWindow   = 241000
	fakeTLSReplayCapacity = 65536
)

type fakeTLSRejection string

const (
	fakeTLSMalformed      fakeTLSRejection = "malformed"
	fakeTLSAuthentication fakeTLSRejection = "authentication"
	fakeTLSTimestamp      fakeTLSRejection = "timestamp"
	fakeTLSReplay         fakeTLSRejection = "replay"
)

type fakeTLSMaskingError struct {
	domain      string
	initialData []byte
	reason      fakeTLSRejection
}

func (e *fakeTLSMaskingError) Error() string {
	return fmt.Sprintf("Fake TLS handshake requires masking: %s", e.reason)
}

type fakeTLSReplayKey [28]byte

type fakeTLSCodec struct {
	nowSeconds    func() int64
	monotonicMS   func() int64
	random        io.Reader
	delay         func(time.Duration)
	appDataLength func() int
	capacity      int
	replayMu      sync.Mutex
	replay        map[fakeTLSReplayKey]int64
	replayOrder   []fakeTLSReplayKey
}

func newFakeTLSCodec() *fakeTLSCodec {
	started := time.Now()
	codec := &fakeTLSCodec{
		nowSeconds:  func() int64 { return time.Now().Unix() },
		monotonicMS: func() int64 { return time.Since(started).Milliseconds() },
		random:      rand.Reader,
		capacity:    fakeTLSReplayCapacity,
		replay:      make(map[fakeTLSReplayKey]int64),
	}
	codec.delay = func(duration time.Duration) { time.Sleep(duration) }
	codec.appDataLength = func() int {
		var value [1]byte
		if _, err := io.ReadFull(codec.random, value[:]); err != nil {
			return 64
		}
		return 64 + int(value[0]%97)
	}
	return codec
}

var defaultFakeTLS = newFakeTLSCodec()

func (c *fakeTLSCodec) accept(input io.Reader, output io.Writer, secret []byte, domain string, prefix []byte) (io.Reader, io.Writer, error) {
	if len(secret) != 16 || domain == "" || len(prefix) > 5 {
		return nil, nil, fmt.Errorf("invalid Fake TLS setup")
	}
	header := make([]byte, 5)
	copy(header, prefix)
	if _, err := io.ReadFull(input, header[len(prefix):]); err != nil {
		return nil, nil, err
	}
	reject := func(data []byte, reason fakeTLSRejection) (io.Reader, io.Writer, error) {
		return nil, nil, &fakeTLSMaskingError{domain: domain, initialData: data, reason: reason}
	}
	length := int(binary.BigEndian.Uint16(header[3:]))
	if header[0] != 0x16 || header[1] != 3 || header[2] < 1 || header[2] > 3 || length < 41 || length > fakeTLSMaxPayload {
		return reject(header, fakeTLSMalformed)
	}
	hello := make([]byte, 5+length)
	copy(hello, header)
	if _, err := io.ReadFull(input, hello[5:]); err != nil {
		return nil, nil, err
	}
	info, err := parseFakeTLSHello(hello)
	if err != nil {
		return reject(hello, fakeTLSMalformed)
	}
	clientRandom := hello[fakeTLSRandomOffset : fakeTLSRandomOffset+fakeTLSRandomLength]
	zeroed := append([]byte(nil), hello...)
	clear(zeroed[fakeTLSRandomOffset : fakeTLSRandomOffset+fakeTLSRandomLength])
	expected := fakeTLSHMAC(secret, zeroed)
	if subtle.ConstantTimeCompare(expected[:28], clientRandom[:28]) != 1 {
		return reject(hello, fakeTLSAuthentication)
	}
	var timestamp uint32
	for i := 0; i < 4; i++ {
		timestamp |= uint32(clientRandom[28+i]^expected[28+i]) << (8 * i)
	}
	now := c.nowSeconds()
	if int64(timestamp) < now-fakeTLSTimeTolerance || int64(timestamp) > now+fakeTLSTimeTolerance {
		return reject(hello, fakeTLSTimestamp)
	}
	if !c.firstSeen(clientRandom) {
		return reject(hello, fakeTLSReplay)
	}
	response, err := c.serverHello(secret, clientRandom, info)
	if err != nil {
		return nil, nil, err
	}
	var jitter [1]byte
	if _, err := io.ReadFull(c.random, jitter[:]); err != nil {
		return nil, nil, err
	}
	c.delay(time.Duration(8+int(jitter[0]%25)) * time.Millisecond)
	if err := writeAll(output, response); err != nil {
		return nil, nil, err
	}
	return &fakeTLSRecordReader{source: input}, &fakeTLSRecordWriter{destination: output}, nil
}

func (c *fakeTLSCodec) firstSeen(value []byte) bool {
	c.replayMu.Lock()
	defer c.replayMu.Unlock()
	now := c.monotonicMS()
	for len(c.replayOrder) > 0 {
		key := c.replayOrder[0]
		if c.replay[key] > now {
			break
		}
		delete(c.replay, key)
		c.replayOrder = c.replayOrder[1:]
	}
	var key fakeTLSReplayKey
	copy(key[:], value[:28])
	if _, exists := c.replay[key]; exists {
		return false
	}
	if len(c.replay) >= c.capacity {
		oldest := c.replayOrder[0]
		delete(c.replay, oldest)
		c.replayOrder = c.replayOrder[1:]
	}
	c.replay[key] = now + fakeTLSReplayWindow
	c.replayOrder = append(c.replayOrder, key)
	return true
}

type fakeTLSHelloInfo struct {
	session []byte
	suites  map[uint16]bool
	shares  map[uint16]int
}

func parseFakeTLSHello(data []byte) (*fakeTLSHelloInfo, error) {
	if len(data) < 46 || data[5] != 1 || data[6] != 0 || int(binary.BigEndian.Uint16(data[7:9])) != len(data)-9 {
		return nil, errors.New("invalid ClientHello")
	}
	cursor := &fakeTLSCursor{data: data, position: 43, end: len(data)}
	sessionLength, err := cursor.byte()
	if err != nil || sessionLength > 32 {
		return nil, errors.New("invalid session ID")
	}
	session, err := cursor.bytes(sessionLength)
	if err != nil {
		return nil, err
	}
	suiteLength, err := cursor.word()
	if err != nil || suiteLength < 2 || suiteLength%2 != 0 {
		return nil, errors.New("invalid cipher suites")
	}
	suitesCursor, err := cursor.section(suiteLength)
	if err != nil {
		return nil, err
	}
	info := &fakeTLSHelloInfo{suites: make(map[uint16]bool), shares: make(map[uint16]int)}
	for suitesCursor.remaining() > 0 {
		suite, err := suitesCursor.word()
		if err != nil {
			return nil, err
		}
		info.suites[uint16(suite)] = true
	}
	compressionLength, err := cursor.byte()
	if err != nil || compressionLength < 1 {
		return nil, errors.New("missing compression methods")
	}
	if _, err := cursor.bytes(compressionLength); err != nil {
		return nil, err
	}
	if cursor.remaining() > 0 {
		extensionsLength, err := cursor.word()
		if err != nil {
			return nil, err
		}
		extensions, err := cursor.section(extensionsLength)
		if err != nil || cursor.remaining() != 0 {
			return nil, errors.New("invalid extensions")
		}
		seen := make(map[uint16]bool)
		for extensions.remaining() > 0 {
			kind, err := extensions.word()
			if err != nil {
				return nil, err
			}
			length, err := extensions.word()
			if err != nil {
				return nil, err
			}
			extension, err := extensions.section(length)
			if err != nil || seen[uint16(kind)] {
				return nil, errors.New("invalid extension")
			}
			seen[uint16(kind)] = true
			if kind == 0x0033 {
				entriesLength, err := extension.word()
				if err != nil {
					return nil, err
				}
				entries, err := extension.section(entriesLength)
				if err != nil || extension.remaining() != 0 {
					return nil, errors.New("invalid key shares")
				}
				for entries.remaining() > 0 {
					group, err := entries.word()
					if err != nil {
						return nil, err
					}
					size, err := entries.word()
					if err != nil {
						return nil, err
					}
					if _, err := entries.bytes(size); err != nil {
						return nil, err
					}
					if _, exists := info.shares[uint16(group)]; !exists {
						info.shares[uint16(group)] = size
					}
				}
			}
		}
	}
	if sessionLength == 32 {
		info.session = session
	} else {
		info.session = make([]byte, 32)
	}
	return info, nil
}

type fakeTLSCursor struct {
	data     []byte
	position int
	end      int
}

func (c *fakeTLSCursor) remaining() int {
	return c.end - c.position
}

func (c *fakeTLSCursor) byte() (int, error) {
	if c.remaining() < 1 {
		return 0, io.ErrUnexpectedEOF
	}
	value := int(c.data[c.position])
	c.position++
	return value, nil
}

func (c *fakeTLSCursor) word() (int, error) {
	if c.remaining() < 2 {
		return 0, io.ErrUnexpectedEOF
	}
	value := int(binary.BigEndian.Uint16(c.data[c.position:]))
	c.position += 2
	return value, nil
}

func (c *fakeTLSCursor) bytes(length int) ([]byte, error) {
	if length < 0 || length > c.remaining() {
		return nil, io.ErrUnexpectedEOF
	}
	value := append([]byte(nil), c.data[c.position:c.position+length]...)
	c.position += length
	return value, nil
}

func (c *fakeTLSCursor) section(length int) (*fakeTLSCursor, error) {
	if length < 0 || length > c.remaining() {
		return nil, io.ErrUnexpectedEOF
	}
	section := &fakeTLSCursor{data: c.data, position: c.position, end: c.position + length}
	c.position += length
	return section, nil
}

func (c *fakeTLSCodec) serverHello(secret, clientRandom []byte, info *fakeTLSHelloInfo) ([]byte, error) {
	key := make([]byte, 32)
	if _, err := io.ReadFull(c.random, key); err != nil {
		return nil, err
	}
	key[31] &= 0x7f
	hybrid := info.shares[0x11ec] == 1216
	exchange := key
	group := uint16(0x001d)
	if hybrid {
		hybridKey := make([]byte, 1088)
		if _, err := io.ReadFull(c.random, hybridKey); err != nil {
			return nil, err
		}
		exchange = append(hybridKey, key...)
		group = 0x11ec
	}
	extensions := new(bytes.Buffer)
	fakeTLSWord(extensions, 0x002b)
	fakeTLSWord(extensions, 2)
	fakeTLSWord(extensions, 0x0304)
	fakeTLSWord(extensions, 0x0033)
	fakeTLSWord(extensions, 4+len(exchange))
	fakeTLSWord(extensions, int(group))
	fakeTLSWord(extensions, len(exchange))
	extensions.Write(exchange)
	suite := uint16(0x1301)
	for _, candidate := range []uint16{0x1301, 0x1303, 0x1302} {
		if info.suites[candidate] {
			suite = candidate
			break
		}
	}
	body := new(bytes.Buffer)
	fakeTLSWord(body, 0x0303)
	body.Write(make([]byte, 32))
	body.WriteByte(byte(len(info.session)))
	body.Write(info.session)
	fakeTLSWord(body, int(suite))
	body.WriteByte(0)
	fakeTLSWord(body, extensions.Len())
	body.Write(extensions.Bytes())
	message := new(bytes.Buffer)
	message.Write([]byte{2, 0, byte(body.Len() >> 8), byte(body.Len())})
	message.Write(body.Bytes())
	appLength := c.appDataLength()
	if appLength < 64 || appLength > fakeTLSMaxPayload {
		return nil, errors.New("invalid Fake TLS application data length")
	}
	appData := make([]byte, appLength)
	if _, err := io.ReadFull(c.random, appData); err != nil {
		return nil, err
	}
	response := append(fakeTLSRecord(0x16, message.Bytes()), []byte{0x14, 3, 3, 0, 1, 1}...)
	response = append(response, fakeTLSRecord(0x17, appData)...)
	copy(response[fakeTLSRandomOffset:fakeTLSRandomOffset+fakeTLSRandomLength], fakeTLSHMAC(secret, clientRandom, response))
	return response, nil
}

type fakeTLSRecordReader struct {
	source io.Reader
	left   int
	ended  bool
}

func (r *fakeTLSRecordReader) Read(buffer []byte) (int, error) {
	if len(buffer) == 0 {
		return 0, nil
	}
	if r.ended {
		return 0, io.EOF
	}
	skipped := 0
	for r.left == 0 {
		header := make([]byte, 5)
		if _, err := io.ReadFull(r.source, header[:1]); err != nil {
			r.ended = true
			return 0, err
		}
		if _, err := io.ReadFull(r.source, header[1:]); err != nil {
			return 0, err
		}
		if header[1] != 3 || header[2] != 3 {
			return 0, errors.New("invalid Fake TLS record version")
		}
		size := int(binary.BigEndian.Uint16(header[3:]))
		switch header[0] {
		case 0x14:
			var value [1]byte
			if size != 1 {
				return 0, errors.New("invalid change-cipher-spec")
			}
			if _, err := io.ReadFull(r.source, value[:]); err != nil || value[0] != 1 {
				return 0, errors.New("invalid change-cipher-spec")
			}
		case 0x17:
			r.left = size
		default:
			return 0, errors.New("unexpected Fake TLS record type")
		}
		if r.left == 0 {
			skipped++
			if skipped > 32 {
				return 0, errors.New("too many empty Fake TLS records")
			}
		}
	}
	count := len(buffer)
	if count > r.left {
		count = r.left
	}
	n, err := r.source.Read(buffer[:count])
	r.left -= n
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	if n == 0 && err == nil {
		return 0, io.ErrNoProgress
	}
	return n, err
}

type fakeTLSRecordWriter struct {
	destination io.Writer
	mu          sync.Mutex
}

func (w *fakeTLSRecordWriter) Write(buffer []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	written := 0
	for written < len(buffer) {
		size := len(buffer) - written
		if size > fakeTLSMaxPayload {
			size = fakeTLSMaxPayload
		}
		header := []byte{0x17, 3, 3, byte(size >> 8), byte(size)}
		if err := writeAll(w.destination, header); err != nil {
			return written, err
		}
		if err := writeAll(w.destination, buffer[written:written+size]); err != nil {
			return written, err
		}
		written += size
	}
	return written, nil
}

func fakeTLSHMAC(secret []byte, parts ...[]byte) []byte {
	mac := hmac.New(sha256.New, secret)
	for _, part := range parts {
		mac.Write(part)
	}
	return mac.Sum(nil)
}

func fakeTLSWord(buffer *bytes.Buffer, value int) {
	_ = binary.Write(buffer, binary.BigEndian, uint16(value))
}

func fakeTLSRecord(kind byte, payload []byte) []byte {
	result := []byte{kind, 3, 3, byte(len(payload) >> 8), byte(len(payload))}
	return append(result, payload...)
}
