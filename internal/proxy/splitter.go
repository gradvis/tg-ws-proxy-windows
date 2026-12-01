package proxy

import (
	"encoding/binary"
	"fmt"
)

type msgSplitter struct {
	tag       uint32
	encrypted []byte
	plain     []byte
	disabled  bool
}

func newMsgSplitter(tag uint32) *msgSplitter {
	return &msgSplitter{tag: tag}
}

func (s *msgSplitter) split(encrypted, plain []byte) ([][]byte, error) {
	if len(encrypted) != len(plain) {
		return nil, fmt.Errorf("splitter chunks have different lengths")
	}
	if len(encrypted) == 0 {
		return nil, nil
	}
	if s.disabled {
		return [][]byte{encrypted}, nil
	}
	s.encrypted = append(s.encrypted, encrypted...)
	s.plain = append(s.plain, plain...)
	var parts [][]byte
	offset := 0
	for offset < len(s.encrypted) {
		length, complete, err := s.packetLen(offset)
		if err != nil {
			return nil, err
		}
		if !complete {
			break
		}
		if length == 0 {
			parts = append(parts, append([]byte(nil), s.encrypted[offset:]...))
			s.encrypted = nil
			s.plain = nil
			s.disabled = true
			return parts, nil
		}
		parts = append(parts, append([]byte(nil), s.encrypted[offset:offset+length]...))
		offset += length
	}
	if offset > 0 {
		s.encrypted = append([]byte(nil), s.encrypted[offset:]...)
		s.plain = append([]byte(nil), s.plain[offset:]...)
	}
	if len(s.encrypted) > maxPacketLen+4 {
		return nil, fmt.Errorf("MTProto splitter buffer is too large")
	}
	return parts, nil
}

func (s *msgSplitter) flush() [][]byte {
	if len(s.encrypted) == 0 {
		return nil
	}
	tail := s.encrypted
	s.encrypted = nil
	s.plain = nil
	return [][]byte{tail}
}

func (s *msgSplitter) packetLen(offset int) (length int, complete bool, err error) {
	available := len(s.plain) - offset
	if available == 0 {
		return 0, false, nil
	}
	if s.tag == tagAbridged {
		first := s.plain[offset]
		header := 1
		words := int(first & 0x7f)
		if first == 0x7f || first == 0xff {
			if available < 4 {
				return 0, false, nil
			}
			header = 4
			words = int(s.plain[offset+1]) | int(s.plain[offset+2])<<8 | int(s.plain[offset+3])<<16
		}
		if words == 0 {
			return 0, true, nil
		}
		if words > maxPacketLen/4 {
			return 0, false, fmt.Errorf("MTProto packet is too large")
		}
		length = header + words*4
	} else if s.tag == tagIntermediate || s.tag == tagPaddedIntermediate {
		if available < 4 {
			return 0, false, nil
		}
		payload := int(binary.LittleEndian.Uint32(s.plain[offset:]) & 0x7fffffff)
		if payload == 0 {
			return 0, true, nil
		}
		if payload > maxPacketLen {
			return 0, false, fmt.Errorf("MTProto packet is too large")
		}
		length = 4 + payload
	} else {
		return 0, true, nil
	}
	return length, available >= length, nil
}
