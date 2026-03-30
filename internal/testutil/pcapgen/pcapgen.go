// Package pcapgen builds synthetic pcap files from raw HTTP request bytes.
// Each request lands in its own TCP flow (unique source port), with a
// minimal Ethernet/IPv4/TCP envelope. The output is byte-identical between
// runs for a fixed input, so integration tests can rely on it.
package pcapgen

import (
	"fmt"
	"io"
	"net"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// Request is one synthetic HTTP request placed in its own TCP flow.
type Request struct {
	SrcIP   net.IP
	DstIP   net.IP
	SrcPort uint16
	DstPort uint16
	Raw     []byte // full HTTP request bytes (start-line + headers + body)
}

// Builder accumulates packets into a pcapgo Writer. Use Write to stream into
// any io.Writer (bytes.Buffer for in-memory, *os.File for on-disk).
type Builder struct {
	w     *pcapgo.Writer
	mtu   int
	clock time.Time
}

// NewBuilder writes the pcap global header to dst and returns a Builder
// ready to accept AddRequest calls. mtu caps the per-segment payload; the
// builder fragments long bodies across multiple TCP segments accordingly.
func NewBuilder(dst io.Writer, mtu int) (*Builder, error) {
	if mtu <= 0 {
		mtu = 1400
	}
	w := pcapgo.NewWriter(dst)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		return nil, err
	}
	return &Builder{
		w:     w,
		mtu:   mtu,
		clock: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
	}, nil
}

// AddRequest serialises one request as a single TCP flow with PSH+ACK data
// segments. We skip the SYN handshake — tcpassembly accepts mid-flow streams
// as long as the first observed payload contains the HTTP request line.
func (b *Builder) AddRequest(r Request) error {
	if r.SrcIP == nil {
		r.SrcIP = net.IPv4(10, 0, 0, 1)
	}
	if r.DstIP == nil {
		r.DstIP = net.IPv4(10, 0, 0, 2)
	}
	if r.DstPort == 0 {
		r.DstPort = 80
	}
	if r.SrcPort == 0 {
		return fmt.Errorf("SrcPort must be non-zero (unique per flow)")
	}

	seq := uint32(1)
	for off := 0; off < len(r.Raw); off += b.mtu {
		end := off + b.mtu
		if end > len(r.Raw) {
			end = len(r.Raw)
		}
		chunk := r.Raw[off:end]
		isLast := end == len(r.Raw)

		pkt, err := b.makePacket(r, seq, chunk, isLast)
		if err != nil {
			return err
		}
		ci := gopacket.CaptureInfo{
			Timestamp:     b.clock,
			CaptureLength: len(pkt),
			Length:        len(pkt),
		}
		if err := b.w.WritePacket(ci, pkt); err != nil {
			return err
		}
		b.clock = b.clock.Add(time.Microsecond * 10)
		seq += uint32(len(chunk))
	}
	return nil
}

func (b *Builder) makePacket(r Request, seq uint32, payload []byte, fin bool) ([]byte, error) {
	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x01},
		DstMAC:       net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x02},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{
		Version:  4,
		IHL:      5,
		TTL:      64,
		Protocol: layers.IPProtocolTCP,
		SrcIP:    r.SrcIP.To4(),
		DstIP:    r.DstIP.To4(),
	}
	tcp := &layers.TCP{
		SrcPort: layers.TCPPort(r.SrcPort),
		DstPort: layers.TCPPort(r.DstPort),
		Seq:     seq,
		Window:  65535,
		ACK:     true,
		PSH:     true,
		FIN:     fin,
	}
	if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
		return nil, err
	}

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip, tcp, gopacket.Payload(payload)); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
