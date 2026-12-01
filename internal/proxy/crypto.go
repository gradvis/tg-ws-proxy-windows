package proxy

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	handshakeLen = 64
	maxPacketLen = 16 * 1024 * 1024

	tagAbridged           = uint32(0xefefefef)
	tagIntermediate       = uint32(0xeeeeeeee)
	tagPaddedIntermediate = uint32(0xdddddddd)
)

var errInvalidHandshake = errors.New("invalid MTProto handshake")

type handshake struct {
	protoTag        uint32
	dc              int16
	clientDecrypt   cipher.Stream
	clientEncrypt   cipher.Stream
	telegramDecrypt cipher.Stream
	telegramEncrypt cipher.Stream
	relayInit       []byte
}

func deriveKey(prekey, secret []byte) []byte {
	h := sha256.New()
	h.Write(prekey)
	h.Write(secret)
	return h.Sum(nil)
}

func newCTR(key, iv []byte) cipher.Stream {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	return cipher.NewCTR(block, iv)
}

func parseHandshake(init, secret []byte) (*handshake, error) {
	if len(init) != handshakeLen || len(secret) != 16 {
		return nil, errInvalidHandshake
	}
	prekeyIV := init[8:56]
	decrypted := make([]byte, handshakeLen)
	newCTR(deriveKey(prekeyIV[:32], secret), prekeyIV[32:]).XORKeyStream(decrypted, init)
	tag := binary.LittleEndian.Uint32(decrypted[56:60])
	if tag != tagAbridged && tag != tagIntermediate && tag != tagPaddedIntermediate {
		return nil, errInvalidHandshake
	}

	clientDecrypt := newCTR(deriveKey(prekeyIV[:32], secret), prekeyIV[32:])
	clientDecrypt.XORKeyStream(make([]byte, handshakeLen), make([]byte, handshakeLen))
	reversed := reverse(prekeyIV)
	clientEncrypt := newCTR(deriveKey(reversed[:32], secret), reversed[32:])
	return &handshake{
		protoTag:      tag,
		dc:            int16(binary.LittleEndian.Uint16(decrypted[60:62])),
		clientDecrypt: clientDecrypt,
		clientEncrypt: clientEncrypt,
	}, nil
}

func (h *handshake) prepareRelay() error {
	if h.dc == 0 {
		return errInvalidHandshake
	}
	media := h.dc < 0
	dc := int(h.dc)
	if dc < 0 {
		dc = -dc
	}
	test := dc >= 10000
	if test {
		dc -= 10000
	}
	if dc < 1 || dc > 10000 {
		return errInvalidHandshake
	}
	relayDC := int16(dc)
	if media {
		relayDC = -relayDC
	}
	init, decrypt, encrypt, err := generateRelayInit(h.protoTag, relayDC)
	if err != nil {
		return err
	}
	h.relayInit = init
	h.telegramDecrypt = decrypt
	h.telegramEncrypt = encrypt
	return nil
}

func (h *handshake) target() (dc int, media, test bool) {
	dc = int(h.dc)
	media = dc < 0
	if media {
		dc = -dc
	}
	test = dc >= 10000
	if test {
		dc -= 10000
	}
	return
}

func generateRelayInit(tag uint32, dc int16) ([]byte, cipher.Stream, cipher.Stream, error) {
	var tail [8]byte
	binary.LittleEndian.PutUint32(tail[:4], tag)
	binary.LittleEndian.PutUint16(tail[4:6], uint16(dc))
	for {
		init := make([]byte, handshakeLen)
		if _, err := rand.Read(init); err != nil {
			return nil, nil, nil, fmt.Errorf("generate relay handshake: %w", err)
		}
		if !validInitialBytes(init) {
			continue
		}
		if _, err := rand.Read(tail[6:]); err != nil {
			return nil, nil, nil, fmt.Errorf("generate relay handshake: %w", err)
		}
		keyIV := init[8:56]
		encrypted := make([]byte, handshakeLen)
		newCTR(keyIV[:32], keyIV[32:]).XORKeyStream(encrypted, init)
		for i := 0; i < len(tail); i++ {
			init[56+i] = tail[i] ^ encrypted[56+i] ^ init[56+i]
		}
		encrypt := newCTR(keyIV[:32], keyIV[32:])
		encrypt.XORKeyStream(make([]byte, handshakeLen), make([]byte, handshakeLen))
		reversed := reverse(keyIV)
		decrypt := newCTR(reversed[:32], reversed[32:])
		return init, decrypt, encrypt, nil
	}
}

func validInitialBytes(init []byte) bool {
	if len(init) < handshakeLen || init[0] == 0xef {
		return false
	}
	reserved := [][]byte{
		[]byte("HEAD"), []byte("POST"), []byte("GET "), []byte("OPTI"),
		{0xee, 0xee, 0xee, 0xee}, {0xdd, 0xdd, 0xdd, 0xdd}, {0x16, 0x03, 0x01, 0x02},
	}
	for _, prefix := range reserved {
		if bytes.Equal(init[:4], prefix) {
			return false
		}
	}
	return !bytes.Equal(init[4:8], make([]byte, 4))
}

func reverse(data []byte) []byte {
	result := append([]byte(nil), data...)
	for i, j := 0, len(result)-1; i < j; i, j = i+1, j-1 {
		result[i], result[j] = result[j], result[i]
	}
	return result
}
