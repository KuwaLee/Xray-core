package shadowquic

// Ported from mihomo's transport/shadowquic (state.go), MIT licensed.

import (
	"context"
	"io"
	"sync"

	"github.com/apernet/quic-go"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

const maxPendingPacketsPerID = 32

type udpMode uint8

const (
	udpModeDatagram udpMode = iota
	udpModeStream
)

type receivedPacket struct {
	data []byte
	dest net.Destination
}

// connState is the per-QUIC-connection UDP state. Each connection keeps two
// context ID spaces, one per direction, shared by all its associations.
type connState struct {
	quicConn *quic.Conn
	ctx      context.Context
	cancel   context.CancelFunc

	mu         sync.Mutex
	nextID     uint16
	activeSend map[uint16]struct{}
	recv       map[uint16]*recvSlot
}

type recvSlot struct {
	ready   chan struct{}
	target  *recvTarget
	pending [][]byte
}

type recvTarget struct {
	assoc *association
	dest  net.Destination
}

func newConnState(quicConn *quic.Conn) *connState {
	ctx, cancel := context.WithCancel(quicConn.Context())
	state := &connState{
		quicConn:   quicConn,
		ctx:        ctx,
		cancel:     cancel,
		activeSend: make(map[uint16]struct{}),
		recv:       make(map[uint16]*recvSlot),
	}
	go state.handleDatagrams()
	go state.handleUniStreams()
	return state
}

func (s *connState) closed() bool {
	select {
	case <-s.ctx.Done():
		return true
	default:
		return false
	}
}

func (s *connState) handleDatagrams() {
	for {
		message, err := s.quicConn.ReceiveDatagram(s.ctx)
		if err != nil {
			s.cancel()
			return
		}
		id, payload, err := DecodeDatagram(message)
		if err != nil {
			continue
		}
		s.feedDatagram(id, payload)
	}
}

func (s *connState) handleUniStreams() {
	for {
		stream, err := s.quicConn.AcceptUniStream(s.ctx)
		if err != nil {
			s.cancel()
			return
		}
		go s.handleUniStream(stream)
	}
}

func (s *connState) handleUniStream(stream *quic.ReceiveStream) {
	defer stream.CancelRead(0)

	id, err := ReadUint16(stream)
	if err != nil {
		return
	}
	target, err := s.waitRecvTarget(id)
	if err != nil {
		return
	}
	for {
		length, err := ReadUint16(stream)
		if err != nil {
			return
		}
		payload := make([]byte, int(length))
		if _, err = io.ReadFull(stream, payload); err != nil {
			return
		}
		target.assoc.deliver(receivedPacket{data: payload, dest: target.dest})
	}
}

func (s *connState) feedDatagram(id uint16, payload []byte) {
	s.mu.Lock()
	slot := s.recv[id]
	if slot != nil && slot.target != nil {
		target := slot.target
		s.mu.Unlock()
		target.assoc.deliver(receivedPacket{data: payload, dest: target.dest})
		return
	}
	// The datagram overtook the control stream announcing its context ID;
	// keep a few until the ID is registered.
	if slot == nil {
		slot = &recvSlot{ready: make(chan struct{})}
		s.recv[id] = slot
	}
	if len(slot.pending) < maxPendingPacketsPerID {
		slot.pending = append(slot.pending, append([]byte(nil), payload...))
	}
	s.mu.Unlock()
}

func (s *connState) waitRecvTarget(id uint16) (*recvTarget, error) {
	for {
		s.mu.Lock()
		slot := s.recv[id]
		if slot == nil {
			slot = &recvSlot{ready: make(chan struct{})}
			s.recv[id] = slot
		}
		if slot.target != nil {
			target := slot.target
			s.mu.Unlock()
			return target, nil
		}
		ready := slot.ready
		s.mu.Unlock()

		select {
		case <-ready:
		case <-s.ctx.Done():
			return nil, errClosed
		}
	}
}

func (s *connState) storeRecv(id uint16, assoc *association, dest net.Destination) {
	s.mu.Lock()
	slot := s.recv[id]
	if slot == nil {
		slot = &recvSlot{ready: make(chan struct{})}
		s.recv[id] = slot
	}
	wasPending := slot.target == nil
	slot.target = &recvTarget{assoc: assoc, dest: dest}
	pending := slot.pending
	slot.pending = nil
	if wasPending {
		close(slot.ready)
	}
	s.mu.Unlock()

	for _, packet := range pending {
		assoc.deliver(receivedPacket{data: packet, dest: dest})
	}
}

func (s *connState) removeRecvIDs(assoc *association, ids map[uint16]struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id := range ids {
		slot := s.recv[id]
		if slot != nil && slot.target != nil && slot.target.assoc == assoc {
			delete(s.recv, id)
		}
	}
}

func (s *connState) allocSendID() (uint16, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	start := s.nextID
	for {
		id := s.nextID
		s.nextID++
		if _, exists := s.activeSend[id]; !exists {
			s.activeSend[id] = struct{}{}
			return id, nil
		}
		if s.nextID == start {
			return 0, errors.New("shadowquic: too many udp contexts")
		}
	}
}

func (s *connState) releaseSendIDs(ids map[uint16]struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id := range ids {
		delete(s.activeSend, id)
	}
}
