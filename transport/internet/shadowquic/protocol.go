package shadowquic

import (
	"encoding/binary"
	"io"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

// Wire format, see PROTOCOL.typ of spongebob888/shadowquic.
const (
	CommandConnect           byte = 0x01
	CommandBind              byte = 0x02
	CommandAssociateDatagram byte = 0x03
	CommandAssociateStream   byte = 0x04
	CommandAuthenticate      byte = 0x05
	CommandExtension         byte = 0xff

	addrTypeIPv4   byte = 0x01
	addrTypeDomain byte = 0x03
	addrTypeIPv6   byte = 0x04
)

const maxUDPPacketSize = 0xffff

var (
	errInvalidAddress  = errors.New("shadowquic: invalid address")
	errInvalidDatagram = errors.New("shadowquic: invalid datagram")
	errPacketTooLarge  = errors.New("shadowquic: packet too large")
	errClosed          = io.ErrClosedPipe
)

// ReadAddr reads a SOCKSADDR (ATYP | ADDR | PORT).
func ReadAddr(r io.Reader, network net.Network) (net.Destination, error) {
	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		return net.Destination{}, err
	}
	var address net.Address
	switch atyp[0] {
	case addrTypeIPv4:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return net.Destination{}, err
		}
		address = net.IPAddress(ip[:])
	case addrTypeIPv6:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return net.Destination{}, err
		}
		address = net.IPAddress(ip[:])
	case addrTypeDomain:
		var length [1]byte
		if _, err := io.ReadFull(r, length[:]); err != nil {
			return net.Destination{}, err
		}
		domain := make([]byte, length[0])
		if _, err := io.ReadFull(r, domain); err != nil {
			return net.Destination{}, err
		}
		address = net.ParseAddress(string(domain))
	default:
		return net.Destination{}, errors.New("shadowquic: unknown address type ", atyp[0])
	}
	var port [2]byte
	if _, err := io.ReadFull(r, port[:]); err != nil {
		return net.Destination{}, err
	}
	return net.Destination{
		Network: network,
		Address: address,
		Port:    net.PortFromBytes(port[:]),
	}, nil
}

// AppendAddr appends dest as a SOCKSADDR.
func AppendAddr(b []byte, dest net.Destination) ([]byte, error) {
	switch dest.Address.Family() {
	case net.AddressFamilyIPv4:
		b = append(b, addrTypeIPv4)
		b = append(b, dest.Address.IP().To4()...)
	case net.AddressFamilyIPv6:
		b = append(b, addrTypeIPv6)
		b = append(b, dest.Address.IP().To16()...)
	case net.AddressFamilyDomain:
		domain := dest.Address.Domain()
		if len(domain) == 0 || len(domain) > 255 {
			return nil, errInvalidAddress
		}
		b = append(b, addrTypeDomain, byte(len(domain)))
		b = append(b, domain...)
	default:
		return nil, errInvalidAddress
	}
	return binary.BigEndian.AppendUint16(b, uint16(dest.Port)), nil
}

// WriteRequest writes a command followed by its SOCKSADDR in one write.
func WriteRequest(w io.Writer, command byte, dest net.Destination) error {
	b, err := AppendAddr([]byte{command}, dest)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

func ReadCommand(r io.Reader) (byte, error) {
	var b [1]byte
	_, err := io.ReadFull(r, b[:])
	return b[0], err
}

// WriteUDPControl registers a context ID for dest on the control stream.
func WriteUDPControl(w io.Writer, dest net.Destination, id uint16) error {
	b, err := AppendAddr(nil, dest)
	if err != nil {
		return err
	}
	_, err = w.Write(binary.BigEndian.AppendUint16(b, id))
	return err
}

func ReadUDPControl(r io.Reader) (net.Destination, uint16, error) {
	dest, err := ReadAddr(r, net.Network_UDP)
	if err != nil {
		return net.Destination{}, 0, err
	}
	id, err := ReadUint16(r)
	if err != nil {
		return net.Destination{}, 0, err
	}
	return dest, id, nil
}

func EncodeDatagram(id uint16, payload []byte) ([]byte, error) {
	if len(payload) > maxUDPPacketSize {
		return nil, errPacketTooLarge
	}
	packet := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(packet[:2], id)
	copy(packet[2:], payload)
	return packet, nil
}

func DecodeDatagram(packet []byte) (uint16, []byte, error) {
	if len(packet) < 2 {
		return 0, nil, errInvalidDatagram
	}
	return binary.BigEndian.Uint16(packet[:2]), packet[2:], nil
}

func WritePacketStreamHeader(w io.Writer, id uint16) error {
	_, err := w.Write(binary.BigEndian.AppendUint16(nil, id))
	return err
}

func WritePacketStreamPayload(w io.Writer, payload []byte) error {
	if len(payload) > maxUDPPacketSize {
		return errPacketTooLarge
	}
	b := make([]byte, 2, 2+len(payload))
	binary.BigEndian.PutUint16(b, uint16(len(payload)))
	_, err := w.Write(append(b, payload...))
	return err
}

func ReadUint16(r io.Reader) (uint16, error) {
	var b [2]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(b[:]), nil
}

// addrKey identifies a destination by its wire encoding, so a domain and the
// IP it resolves to stay distinct, as the protocol requires.
func addrKey(dest net.Destination) (string, error) {
	b, err := AppendAddr(nil, dest)
	return string(b), err
}
