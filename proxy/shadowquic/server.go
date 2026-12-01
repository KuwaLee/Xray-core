package shadowquic

import (
	"context"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/proxy/shadowquic/account"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/shadowquic"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// Server is the ShadowQUIC inbound. The QUIC side, JLS authentication and
// the wire protocol live in transport/internet/shadowquic, which hands every
// proxied TCP stream and UDP association over as a connection.
type Server struct {
	validator     *account.Validator
	policyManager policy.Manager
}

func NewServer(ctx context.Context, config *ServerConfig) (*Server, error) {
	streamSettings := session.StreamSettingsFromContext(ctx).(*internet.MemoryStreamConfig)
	if _, ok := streamSettings.ProtocolSettings.(*shadowquic.Config); !ok {
		return nil, errors.New(`shadowquic: the inbound needs "network": "shadowquic" in streamSettings`)
	}

	validator := account.NewValidator()
	for _, user := range config.Users {
		u, err := user.ToMemoryUser()
		if err != nil {
			return nil, errors.New("shadowquic: failed to get user").Base(err)
		}
		if err := validator.Add(u); err != nil {
			return nil, err
		}
	}

	v := core.MustFromContext(ctx)
	return &Server{
		validator:     validator,
		policyManager: v.GetFeature(policy.ManagerType()).(policy.Manager),
	}, nil
}

// ShadowquicInboundValidator is read by the inbound worker to hand the users
// to the transport listener.
func (s *Server) ShadowquicInboundValidator() *account.Validator {
	return s.validator
}

func (s *Server) AddUser(_ context.Context, user *protocol.MemoryUser) error {
	return s.validator.Add(user)
}

func (s *Server) RemoveUser(_ context.Context, email string) error {
	return s.validator.DelByEmail(email)
}

func (s *Server) GetUser(_ context.Context, email string) *protocol.MemoryUser {
	return s.validator.GetByEmail(email)
}

func (s *Server) GetUsers(context.Context) []*protocol.MemoryUser {
	return s.validator.GetAll()
}

func (s *Server) GetUsersCount(context.Context) int64 {
	return s.validator.GetCount()
}

func (s *Server) Network() []net.Network {
	return []net.Network{net.Network_TCP}
}

func (s *Server) Process(ctx context.Context, network net.Network, conn stat.Connection, dispatcher routing.Dispatcher) error {
	inbound := session.InboundFromContext(ctx)
	inbound.Name = "shadowquic"
	inbound.User = &protocol.MemoryUser{}

	var readCounter, writeCounter stats.Counter
	if c, ok := conn.(*stat.CounterConnection); ok {
		readCounter, writeCounter = c.ReadCounter, c.WriteCounter
	}
	iConn := stat.TryUnwrapStatsConn(conn)
	if v, ok := iConn.(interface{ User() *protocol.MemoryUser }); ok && v.User() != nil {
		inbound.User = v.User()
	}

	switch c := iConn.(type) {
	case *shadowquic.StreamConn:
		inbound.CanSpliceCopy = 3
		dest := c.Target()
		ctx = log.ContextWithAccessMessage(ctx, &log.AccessMessage{
			From:   conn.RemoteAddr(),
			To:     dest,
			Status: log.AccessAccepted,
			Email:  inbound.User.Email,
		})
		errors.LogInfo(ctx, "tunnelling request to ", dest)
		return dispatcher.DispatchLink(ctx, dest, &transport.Link{
			Reader: buf.NewReader(conn),
			Writer: buf.NewWriter(conn),
		})
	case *shadowquic.PacketConn:
		reader := &packetReader{conn: c, counter: readCounter}
		first, err := reader.ReadMultiBuffer()
		if err != nil {
			return err
		}
		reader.first = first
		dest := *first[0].UDP
		ctx = log.ContextWithAccessMessage(ctx, &log.AccessMessage{
			From:   conn.RemoteAddr(),
			To:     dest,
			Status: log.AccessAccepted,
			Email:  inbound.User.Email,
		})
		errors.LogInfo(ctx, "tunnelling UDP association to ", dest)
		return dispatcher.DispatchLink(ctx, dest, &transport.Link{
			Reader: reader,
			Writer: &packetWriter{conn: c, dest: dest, counter: writeCounter},
		})
	default:
		return errors.New("shadowquic: unexpected connection type")
	}
}

// packetReader yields one packet per buffer, with its destination in UDP.
type packetReader struct {
	conn    *shadowquic.PacketConn
	first   buf.MultiBuffer
	counter stats.Counter
}

func (r *packetReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if r.first != nil {
		mb := r.first
		r.first = nil
		return mb, nil
	}
	for {
		payload, dest, err := r.conn.ReadPacket()
		if err != nil {
			return nil, err
		}
		if len(payload) > buf.Size {
			continue
		}
		if r.counter != nil {
			r.counter.Add(int64(len(payload)))
		}
		b := buf.New()
		b.Write(payload)
		b.UDP = &dest
		return buf.MultiBuffer{b}, nil
	}
}

// packetWriter sends each buffer back from the address in its UDP field,
// falling back to the association's first destination.
type packetWriter struct {
	conn    *shadowquic.PacketConn
	dest    net.Destination
	counter stats.Counter
}

func (w *packetWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	defer buf.ReleaseMulti(mb)
	for _, b := range mb {
		source := w.dest
		if b.UDP != nil {
			source = *b.UDP
		}
		source.Network = net.Network_UDP
		if err := w.conn.WritePacket(b.Bytes(), source); err != nil {
			return err
		}
		if w.counter != nil {
			w.counter.Add(int64(b.Len()))
		}
	}
	return nil
}

func init() {
	common.Must(common.RegisterConfig((*ServerConfig)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return NewServer(ctx, config.(*ServerConfig))
	}))
}
