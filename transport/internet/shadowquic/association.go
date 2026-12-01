package shadowquic

// Ported from mihomo's transport/shadowquic (packet.go), MIT licensed.

import (
	"sync"
	"time"

	"github.com/apernet/quic-go"
	"github.com/xtls/xray-core/common/net"
)

const packetInputQueue = 128

// association is one UDP association: a control stream that registers
// destination/context ID pairs, with payloads on datagrams or unistreams.
// It is full cone: packets may go to and come from any destination.
type association struct {
	parent  *connState
	mode    udpMode
	control *quic.Stream

	input chan receivedPacket

	mu         sync.Mutex
	sendIDs    map[string]uint16
	sendIDSet  map[uint16]struct{}
	recvIDSet  map[uint16]struct{}
	uniStreams map[string]*quic.SendStream

	closed    chan struct{}
	closeOnce sync.Once
	closeErr  error
}

func newAssociation(parent *connState, control *quic.Stream, mode udpMode) *association {
	a := &association{
		parent:     parent,
		mode:       mode,
		control:    control,
		input:      make(chan receivedPacket, packetInputQueue),
		sendIDs:    make(map[string]uint16),
		sendIDSet:  make(map[uint16]struct{}),
		recvIDSet:  make(map[uint16]struct{}),
		uniStreams: make(map[string]*quic.SendStream),
		closed:     make(chan struct{}),
	}
	go a.readControl()
	go func() {
		select {
		case <-parent.ctx.Done():
			_ = a.Close()
		case <-a.closed:
		}
	}()
	return a
}

// readControl registers the peer's context IDs. The association lives as long
// as the control stream.
func (a *association) readControl() {
	defer a.Close()
	for {
		dest, id, err := ReadUDPControl(a.control)
		if err != nil {
			return
		}
		a.mu.Lock()
		a.recvIDSet[id] = struct{}{}
		a.mu.Unlock()
		a.parent.storeRecv(id, a, dest)
	}
}

func (a *association) deliver(packet receivedPacket) {
	select {
	case a.input <- packet:
	case <-a.closed:
	default:
	}
}

// ReadPacket returns the next payload and the destination it was sent to.
func (a *association) ReadPacket() ([]byte, net.Destination, error) {
	select {
	case packet := <-a.input:
		return packet.data, packet.dest, nil
	case <-a.closed:
		return nil, net.Destination{}, errClosed
	}
}

// WritePacket sends payload as coming from source.
func (a *association) WritePacket(payload []byte, source net.Destination) error {
	if len(payload) > maxUDPPacketSize {
		return errPacketTooLarge
	}
	select {
	case <-a.closed:
		return errClosed
	default:
	}
	key, err := addrKey(source)
	if err != nil {
		return err
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	id, exists := a.sendIDs[key]
	if !exists {
		if id, err = a.parent.allocSendID(); err != nil {
			return err
		}
		if err = WriteUDPControl(a.control, source, id); err != nil {
			a.parent.releaseSendIDs(map[uint16]struct{}{id: {}})
			return err
		}
		a.sendIDs[key] = id
		a.sendIDSet[id] = struct{}{}
	}

	if a.mode == udpModeStream {
		stream := a.uniStreams[key]
		if stream == nil {
			if stream, err = a.parent.quicConn.OpenUniStreamSync(a.parent.ctx); err != nil {
				return err
			}
			if err = WritePacketStreamHeader(stream, id); err != nil {
				_ = stream.Close()
				return err
			}
			a.uniStreams[key] = stream
		}
		return WritePacketStreamPayload(stream, payload)
	}
	packet, err := EncodeDatagram(id, payload)
	if err != nil {
		return err
	}
	return a.parent.quicConn.SendDatagram(packet)
}

func (a *association) Close() error {
	a.closeOnce.Do(func() {
		close(a.closed)
		a.closeErr = a.close()
	})
	return a.closeErr
}

func (a *association) close() error {
	a.control.CancelRead(0)
	_ = a.control.SetWriteDeadline(time.Now())

	a.mu.Lock()
	sendIDSet := make(map[uint16]struct{}, len(a.sendIDSet))
	for id := range a.sendIDSet {
		sendIDSet[id] = struct{}{}
	}
	recvIDSet := make(map[uint16]struct{}, len(a.recvIDSet))
	for id := range a.recvIDSet {
		recvIDSet[id] = struct{}{}
	}
	for _, stream := range a.uniStreams {
		_ = stream.Close()
	}
	a.mu.Unlock()

	a.parent.releaseSendIDs(sendIDSet)
	a.parent.removeRecvIDs(a, recvIDSet)
	return a.control.Close()
}
