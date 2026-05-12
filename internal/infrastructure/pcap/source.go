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

// LiveSource captures packets directly from a network interface — same
// gopacket handle, just OpenLive instead of OpenOffline. Snaplen 65535 is
// the conventional max-MTU choice; promiscuous mode is optional and off
// by default so a sidecar deployment doesn't pull traffic for other
// containers on the same bridge. Timeout is the pcap read poll interval;
// gopacket recommends `pcap.BlockForever` for low-latency capture, which
// is what we use.
type LiveSource struct {
	Iface       string
	BPF         string
	Promiscuous bool
	BufferSz    int
}

func NewLiveSource(iface, bpf string) *LiveSource {
	return &LiveSource{Iface: iface, BPF: bpf, BufferSz: 1024}
}

func (s *LiveSource) Packets(ctx context.Context) (<-chan gopacket.Packet, error) {
	handle, err := pcap.OpenLive(s.Iface, 65535, s.Promiscuous, pcap.BlockForever)
	if err != nil {
		return nil, fmt.Errorf("open live %q: %w", s.Iface, err)
	}
	if s.BPF != "" {
		if err := handle.SetBPFFilter(s.BPF); err != nil {
			handle.Close()
			return nil, fmt.Errorf("bpf %q: %w", s.BPF, err)
		}
	}

	src := gopacket.NewPacketSource(handle, handle.LinkType())
	src.Lazy = true
	src.NoCopy = true

	out := make(chan gopacket.Packet, s.BufferSz)
	go func() {
		defer close(out)
		defer handle.Close()
		for {
			pkt, err := src.NextPacket()
			if err != nil {
				// LiveSource never sees EOF — keep retrying transient
				// errors; ctx cancellation is the only stop signal.
				select {
				case <-ctx.Done():
					return
				default:
					continue
				}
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
