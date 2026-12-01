package shadowquic

import (
	"context"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/proxy/shadowquic/account"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/shadowquic"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// proxyFirstPayloadTimeout is how long to wait for the first payload to send
// it with the request, as the Trojan outbound does.
const proxyFirstPayloadTimeout = 100 * time.Millisecond

// Client is the ShadowQUIC outbound. The QUIC connection, JLS and the wire
// protocol live in transport/internet/shadowquic; this side writes the
// request and moves the data.
type Client struct {
	server        *protocol.ServerSpec
	account       *account.MemoryAccount
	policyManager policy.Manager
}

func NewClient(ctx context.Context, config *ClientConfig) (*Client, error) {
	streamSettings := session.StreamSettingsFromContext(ctx).(*internet.MemoryStreamConfig)
	if _, ok := streamSettings.ProtocolSettings.(*shadowquic.Config); !ok {
		return nil, errors.New(`shadowquic: the outbound needs "network": "shadowquic" in streamSettings`)
	}
	if config.Server == nil {
		return nil, errors.New("shadowquic: no server")
	}
	server, err := protocol.NewServerSpecFromPB(config.Server)
	if err != nil {
		return nil, errors.New("shadowquic: failed to get server spec").Base(err)
	}
	if server.User == nil {
		return nil, errors.New("shadowquic: no user")
	}
	a, ok := server.User.Account.(*account.MemoryAccount)
	if !ok {
		return nil, errors.New("shadowquic: the user is not a shadowquic account")
	}
	v := core.MustFromContext(ctx)
	return &Client{
		server:        server,
		account:       a,
		policyManager: v.GetFeature(policy.ManagerType()).(policy.Manager),
	}, nil
}

func (c *Client) Process(ctx context.Context, link *transport.Link, dialer internet.Dialer) error {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return errors.New("shadowquic: target not specified")
	}
	ob.Name = "shadowquic"
	ob.CanSpliceCopy = 3
	target := ob.Target
	udp := target.Network == net.Network_UDP

	conn, err := dialer.Dial(shadowquic.ContextWithDial(ctx, c.account, udp), c.server.Destination)
	if err != nil {
		return errors.New("shadowquic: failed to connect to ", c.server.Destination).Base(err)
	}
	defer conn.Close()
	errors.LogInfo(ctx, "tunneling request to ", target, " via ", c.server.Destination.NetAddr())

	sessionPolicy := c.policyManager.ForLevel(c.server.User.Level)
	ctx, cancel := context.WithCancel(ctx)
	timer := signal.CancelAfterInactivity(ctx, cancel, sessionPolicy.Timeouts.ConnectionIdle)

	if !udp {
		requestDone := func() error {
			defer timer.SetTimeout(sessionPolicy.Timeouts.DownlinkOnly)
			// The request has no response; send it with the first payload.
			bufferedWriter := buf.NewBufferedWriter(buf.NewWriter(conn))
			if err := shadowquic.WriteRequest(bufferedWriter, shadowquic.CommandConnect, target); err != nil {
				return errors.New("shadowquic: failed to write request").Base(err)
			}
			if err := buf.CopyOnceTimeout(link.Reader, bufferedWriter, proxyFirstPayloadTimeout); err != nil && err != buf.ErrNotTimeoutReader && err != buf.ErrReadTimeout {
				return err
			}
			if err := bufferedWriter.SetBuffered(false); err != nil {
				return err
			}
			return buf.Copy(link.Reader, bufferedWriter, buf.UpdateActivity(timer))
		}
		responseDone := func() error {
			defer timer.SetTimeout(sessionPolicy.Timeouts.UplinkOnly)
			return buf.Copy(buf.NewReader(conn), link.Writer, buf.UpdateActivity(timer))
		}
		if err := task.Run(ctx, requestDone, task.OnSuccess(responseDone, task.Close(link.Writer))); err != nil {
			return errors.New("shadowquic: connection ends").Base(err)
		}
		return nil
	}

	pc, ok := stat.TryUnwrapStatsConn(conn).(*shadowquic.PacketConn)
	if !ok {
		return errors.New("shadowquic: unexpected connection type for UDP")
	}
	requestDone := func() error {
		defer timer.SetTimeout(sessionPolicy.Timeouts.DownlinkOnly)
		return buf.Copy(link.Reader, &clientPacketWriter{conn: pc, target: target}, buf.UpdateActivity(timer))
	}
	responseDone := func() error {
		defer timer.SetTimeout(sessionPolicy.Timeouts.UplinkOnly)
		return buf.Copy(&clientPacketReader{conn: pc}, link.Writer, buf.UpdateActivity(timer))
	}
	if err := task.Run(ctx, requestDone, task.OnSuccess(responseDone, task.Close(link.Writer))); err != nil {
		return errors.New("shadowquic: UDP association ends").Base(err)
	}
	return nil
}

// clientPacketWriter sends each buffer to the address in its UDP field,
// falling back to the target.
type clientPacketWriter struct {
	conn   *shadowquic.PacketConn
	target net.Destination
}

func (w *clientPacketWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	defer buf.ReleaseMulti(mb)
	for _, b := range mb {
		dest := w.target
		if b.UDP != nil {
			dest = *b.UDP
		}
		dest.Network = net.Network_UDP
		if err := w.conn.WritePacket(b.Bytes(), dest); err != nil {
			return err
		}
	}
	return nil
}

// clientPacketReader yields one packet per buffer, with its source in UDP.
type clientPacketReader struct {
	conn *shadowquic.PacketConn
}

func (r *clientPacketReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	for {
		payload, source, err := r.conn.ReadPacket()
		if err != nil {
			return nil, err
		}
		if len(payload) > buf.Size {
			continue
		}
		b := buf.New()
		b.Write(payload)
		b.UDP = &source
		return buf.MultiBuffer{b}, nil
	}
}

func init() {
	common.Must(common.RegisterConfig((*ClientConfig)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return NewClient(ctx, config.(*ClientConfig))
	}))
}
