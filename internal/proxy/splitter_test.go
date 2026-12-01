package proxy

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestSplitterAllByteBoundaries(t *testing.T) {
	packets := map[uint32][]byte{
		tagAbridged:           {0x81, 1, 2, 3, 4},
		tagIntermediate:       intermediateTestPacket(13, true),
		tagPaddedIntermediate: intermediateTestPacket(17, false),
	}
	for tag, packet := range packets {
		for boundary := 1; boundary < len(packet); boundary++ {
			s := newMsgSplitter(tag)
			parts, err := s.split(packet[:boundary], packet[:boundary])
			if err != nil {
				t.Fatal(err)
			}
			more, err := s.split(packet[boundary:], packet[boundary:])
			if err != nil {
				t.Fatal(err)
			}
			parts = append(parts, more...)
			if len(parts) != 1 || !bytes.Equal(parts[0], packet) {
				t.Fatalf("tag=%x boundary=%d: incorrect split", tag, boundary)
			}
			if tail := s.flush(); len(tail) != 0 {
				t.Fatal("unexpected tail")
			}
		}
	}
}

func TestSplitterMultiplePacketsAndTail(t *testing.T) {
	first := intermediateTestPacket(12, false)
	second := intermediateTestPacket(20, true)
	plain := append(append([]byte(nil), first...), second...)
	s := newMsgSplitter(tagIntermediate)
	parts, err := s.split(plain[:len(first)+3], plain[:len(first)+3])
	if err != nil {
		t.Fatal(err)
	}
	if len(parts) != 1 || !bytes.Equal(parts[0], first) {
		t.Fatal("first packet was not preserved")
	}
	parts, err = s.split(plain[len(first)+3:], plain[len(first)+3:])
	if err != nil {
		t.Fatal(err)
	}
	if len(parts) != 1 || !bytes.Equal(parts[0], second) {
		t.Fatal("second packet was not preserved")
	}

	s = newMsgSplitter(tagIntermediate)
	parts, err = s.split(plain[:len(first)+3], plain[:len(first)+3])
	if err != nil || len(parts) != 1 {
		t.Fatal(err)
	}
	tail := s.flush()
	if len(tail) != 1 || !bytes.Equal(tail[0], second[:3]) {
		t.Fatal("incomplete tail was not preserved")
	}
}

func TestSplitterRejectsOversizedAndMismatchedInput(t *testing.T) {
	header := make([]byte, 4)
	binary.LittleEndian.PutUint32(header, maxPacketLen+1)
	s := newMsgSplitter(tagIntermediate)
	if _, err := s.split(header, header); err == nil {
		t.Fatal("oversized packet was accepted")
	}
	if _, err := newMsgSplitter(tagIntermediate).split([]byte{1}, nil); err == nil {
		t.Fatal("mismatched input was accepted")
	}
}

func intermediateTestPacket(size int, quickack bool) []byte {
	packet := make([]byte, 4+size)
	length := uint32(size)
	if quickack {
		length |= 0x80000000
	}
	binary.LittleEndian.PutUint32(packet, length)
	for i := 4; i < len(packet); i++ {
		packet[i] = byte(i * 31)
	}
	return packet
}
