package shadowquic

import (
	"bytes"
	"testing"

	"github.com/xtls/xray-core/common/net"
)

func TestAddrRoundTrip(t *testing.T) {
	for _, dest := range []net.Destination{
		net.TCPDestination(net.ParseAddress("1.2.3.4"), 443),
		net.TCPDestination(net.ParseAddress("2001:db8::1"), 8443),
		net.TCPDestination(net.ParseAddress("example.com"), 80),
	} {
		b, err := AppendAddr(nil, dest)
		if err != nil {
			t.Fatal(err)
		}
		got, err := ReadAddr(bytes.NewReader(b), net.Network_TCP)
		if err != nil {
			t.Fatal(err)
		}
		if got != dest {
			t.Fatalf("got %v, want %v", got, dest)
		}
	}
}

func TestAddrWireFormat(t *testing.T) {
	// CMD 0x01 | ATYP 0x03 | len | "a.io" | port 443
	var buf bytes.Buffer
	if err := WriteRequest(&buf, CommandConnect, net.TCPDestination(net.ParseAddress("a.io"), 443)); err != nil {
		t.Fatal(err)
	}
	want := []byte{0x01, 0x03, 4, 'a', '.', 'i', 'o', 0x01, 0xbb}
	if !bytes.Equal(buf.Bytes(), want) {
		t.Fatalf("got %x, want %x", buf.Bytes(), want)
	}
}

func TestUDPControlAndDatagram(t *testing.T) {
	dest := net.UDPDestination(net.ParseAddress("8.8.8.8"), 53)
	var buf bytes.Buffer
	if err := WriteUDPControl(&buf, dest, 7); err != nil {
		t.Fatal(err)
	}
	got, id, err := ReadUDPControl(&buf)
	if err != nil || got != dest || id != 7 {
		t.Fatalf("got %v %d %v", got, id, err)
	}

	packet, err := EncodeDatagram(7, []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	id, payload, err := DecodeDatagram(packet)
	if err != nil || id != 7 || string(payload) != "payload" {
		t.Fatalf("got %d %q %v", id, payload, err)
	}
}

func TestAddrKeyKeepsDomainDistinct(t *testing.T) {
	domain, _ := addrKey(net.UDPDestination(net.ParseAddress("localhost"), 53))
	ip, _ := addrKey(net.UDPDestination(net.ParseAddress("127.0.0.1"), 53))
	if domain == ip {
		t.Fatal("domain and IP destinations must not share a context ID")
	}
}

func TestBrutalNegotiation(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteBrutalNegotiationRequest(&buf, 10_000_000); err != nil {
		t.Fatal(err)
	}
	cmd, _ := ReadCommand(&buf)
	opcode, _ := ReadExtensionOpcode(&buf)
	if cmd != CommandExtension || opcode != extensionOpcodeMihomoBrutal {
		t.Fatalf("got cmd %#x opcode %#x", cmd, opcode)
	}
	rx, err := ReadBrutalNegotiationRequest(&buf)
	if err != nil || rx != 10_000_000 {
		t.Fatalf("got %d %v", rx, err)
	}

	buf.Reset()
	if err := WriteBrutalNegotiationResponse(&buf, 12_500_000, true); err != nil {
		t.Fatal(err)
	}
	rx, rxAuto, err := ReadBrutalNegotiationResponse(&buf)
	if err != nil || rx != 12_500_000 || !rxAuto {
		t.Fatalf("got %d %v %v", rx, rxAuto, err)
	}
}
