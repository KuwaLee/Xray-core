package shadowquic

// Ported from mihomo's transport/shadowquic (extension.go and
// extension_brutal.go), MIT licensed.

import (
	"encoding/binary"
	"io"
	"math"
	"time"

	"github.com/apernet/quic-go"
	"github.com/xtls/xray-core/common/errors"
)

const (
	extensionOpcodeConn uint64 = 0x01
	extensionOpcodeUser uint64 = 0x02
	// mihomo's private extension: ASCII "mihomo" + extension id 1.
	extensionOpcodeMihomoBrutal uint64 = 0x6d69686f6d6f0001

	extensionConnGetStats byte = 0x00

	extensionResultOK  byte = 0x00
	extensionResultErr byte = 0x01

	extensionErrNotAvailable byte = 0x00

	extensionConnStatsLen uint32 = 8 + 8 + 8 + 2
)

func ReadExtensionOpcode(r io.Reader) (uint64, error) {
	var b [8]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint64(b[:]), nil
}

func writeExtensionNotAvailable(w io.Writer) error {
	_, err := w.Write([]byte{extensionResultErr, extensionErrNotAvailable})
	return err
}

func writeExtensionConnStats(w io.Writer, conn *quic.Conn) error {
	stats := conn.ConnectionStats()
	rtt := stats.SmoothedRTT
	if rtt == 0 {
		rtt = stats.LatestRTT
	}
	var b [1 + 4 + extensionConnStatsLen]byte
	b[0] = extensionResultOK
	binary.BigEndian.PutUint32(b[1:5], extensionConnStatsLen)
	binary.BigEndian.PutUint64(b[5:13], stats.PacketsLost)
	binary.BigEndian.PutUint64(b[13:21], stats.PacketsSent)
	binary.BigEndian.PutUint64(b[21:29], math.Float64bits(float64(rtt)/float64(time.Millisecond)))
	binary.BigEndian.PutUint16(b[29:31], stats.CurrentMTU)
	_, err := w.Write(b[:])
	return err
}

// Brutal negotiation (mihomo private extension).
//
// Frame: version(1) | flags(1) | payload length(2) | payload. Version 1
// defines the first 8 payload bytes as rx: the receive bandwidth wanted, in
// bytes per second, 0 meaning unknown. Unknown flags and trailing payload
// bytes are ignored so fields can be appended later.
const (
	brutalNegotiationVersion       byte = 1
	brutalNegotiationHeaderLen          = 1 + 1 + 2
	brutalNegotiationMinPayloadLen      = 8
	brutalNegotiationMaxPayloadLen      = 64
	brutalNegotiationFlagRxAuto    byte = 1 << 0
	brutalNegotiationTimeout            = 10 * time.Second
)

var (
	errInvalidBrutalNegotiation = errors.New("shadowquic: invalid brutal negotiation")
	errUnsupportedBrutalVersion = errors.New("shadowquic: unsupported brutal negotiation version")
)

// WriteBrutalNegotiationRequest writes the whole request, command included.
func WriteBrutalNegotiationRequest(w io.Writer, rx uint64) error {
	var b [1 + 8 + brutalNegotiationHeaderLen + brutalNegotiationMinPayloadLen]byte
	b[0] = CommandExtension
	binary.BigEndian.PutUint64(b[1:9], extensionOpcodeMihomoBrutal)
	writeBrutalNegotiationFrame(b[9:], 0, rx)
	_, err := w.Write(b[:])
	return err
}

// ReadBrutalNegotiationRequest reads the request body after the opcode.
func ReadBrutalNegotiationRequest(r io.Reader) (uint64, error) {
	rx, _, err := readBrutalNegotiationFrame(r)
	return rx, err
}

func WriteBrutalNegotiationResponse(w io.Writer, rx uint64, rxAuto bool) error {
	var b [brutalNegotiationHeaderLen + brutalNegotiationMinPayloadLen]byte
	var flags byte
	if rxAuto {
		flags |= brutalNegotiationFlagRxAuto
	}
	writeBrutalNegotiationFrame(b[:], flags, rx)
	_, err := w.Write(b[:])
	return err
}

func ReadBrutalNegotiationResponse(r io.Reader) (rx uint64, rxAuto bool, err error) {
	rx, flags, err := readBrutalNegotiationFrame(r)
	if err != nil {
		return 0, false, err
	}
	return rx, flags&brutalNegotiationFlagRxAuto != 0, nil
}

func writeBrutalNegotiationFrame(b []byte, flags byte, rx uint64) {
	b[0] = brutalNegotiationVersion
	b[1] = flags
	binary.BigEndian.PutUint16(b[2:4], brutalNegotiationMinPayloadLen)
	binary.BigEndian.PutUint64(b[4:12], rx)
}

func readBrutalNegotiationFrame(r io.Reader) (rx uint64, flags byte, err error) {
	var header [brutalNegotiationHeaderLen]byte
	if _, err = io.ReadFull(r, header[:]); err != nil {
		return 0, 0, err
	}
	if header[0] != brutalNegotiationVersion {
		return 0, 0, errUnsupportedBrutalVersion
	}
	payloadLen := int(binary.BigEndian.Uint16(header[2:4]))
	if payloadLen < brutalNegotiationMinPayloadLen || payloadLen > brutalNegotiationMaxPayloadLen {
		return 0, 0, errInvalidBrutalNegotiation
	}
	payload := make([]byte, payloadLen)
	if _, err = io.ReadFull(r, payload); err != nil {
		return 0, 0, err
	}
	return binary.BigEndian.Uint64(payload[:8]), header[1], nil
}
