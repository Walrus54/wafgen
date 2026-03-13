package pcap

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/google/gopacket"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
)

// FileSource streams packets from an offline pcap/pcapng file. It owns the
// pcap handle and closes it when the producer goroutine exits.
type FileSource struct {
	Path     string
	BPF      string // optional filter, e.g. "tcp port 80"
	BufferSz int
}

func NewFileSource(path, bpf string) *FileSource {
	return &FileSource{Path: path, BPF: bpf, BufferSz: 1024}
}

func (s *FileSource) Packets(ctx context.Context) (<-chan gopacket.Packet, error) {
	handle, err := pcap.OpenOffline(s.Path)
	if err != nil {
		return nil, fmt.Errorf("open pcap %q: %w", s.Path, err)
	}
	if s.BPF != "" {
		if err := handle.SetBPFFilter(s.BPF); err != nil {
			handle.Close()
			return nil, fmt.Errorf("bpf %q: %w", s.BPF, err)
		}
	}

	src := gopacket.NewPacketSource(handle, handle.LinkType())
	// Lazy + NoCopy: defer decoding to consumers, share packet-buffer memory
	// across stages. Safe because we never retain packets past their hop.
	src.Lazy = true
	src.NoCopy = true

	out := make(chan gopacket.Packet, s.BufferSz)
	go func() {
		defer close(out)
		defer handle.Close()
		for {
			pkt, err := src.NextPacket()
			if errors.Is(err, io.EOF) {
				return
			}
			if err != nil {
				continue // skip malformed frames silently
			}
			select {
			case <-ctx.Done():
				return
			case out <- pkt:
			}
		}
	}()
	return out, nil
}

// ReaderSource is a pure-Go alternative to FileSource. It reads pcap bytes
// from any io.Reader via pcapgo, sidestepping libpcap entirely — useful for
// tests that synthesise captures in memory and for portability checks.
type ReaderSource struct {
	R        io.Reader
	BufferSz int
}

func NewReaderSource(r io.Reader) *ReaderSource {
	return &ReaderSource{R: r, BufferSz: 1024}
}

func (s *ReaderSource) Packets(ctx context.Context) (<-chan gopacket.Packet, error) {
	reader, err := pcapgo.NewReader(s.R)
	if err != nil {
		return nil, fmt.Errorf("pcapgo reader: %w", err)
	}
	linkType := reader.LinkType()
	out := make(chan gopacket.Packet, s.BufferSz)
	go func() {
		defer close(out)
		for {
			data, ci, err := reader.ReadPacketData()
			if errors.Is(err, io.EOF) {
				return
			}
			if err != nil {
				continue
			}
			pkt := gopacket.NewPacket(data, linkType, gopacket.Lazy)
			pkt.Metadata().CaptureInfo = ci
			select {
			case <-ctx.Done():
				return
			case out <- pkt:
			}
		}
	}()
	return out, nil
}
