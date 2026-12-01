package shadowquic

import (
	"context"
	gotls "crypto/tls"
	goerrors "errors"
	"runtime"
	"sync"
	"time"

	"github.com/apernet/quic-go"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/shadowquic/account"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion/bbr"
	"github.com/xtls/xray-core/transport/internet/stat"
)

const clientCleanupInterval = 30 * time.Second

type dialKey struct{}

// dialOptions is what the outbound passes to the transport for one dial.
type dialOptions struct {
	account  *account.MemoryAccount
	datagram bool
}

// ContextWithDial tells the transport which user to log in as and whether the
// connection is a UDP association.
func ContextWithDial(ctx context.Context, a *account.MemoryAccount, datagram bool) context.Context {
	return context.WithValue(ctx, dialKey{}, dialOptions{account: a, datagram: datagram})
}

// client holds the QUIC connection to one server for one user. Every proxied
// TCP connection and UDP association is a stream on it.
type client struct {
	lock     chan struct{}
	instance *core.Instance
	closed   bool

	dest         net.Destination
	account      account.MemoryAccount
	config       *Config
	socketConfig *internet.SocketConfig
	finalMask    *finalmask.FinalMask
	quicParams   *internet.QuicParams

	tr      *quic.Transport
	pktConn net.PacketConn
	state   *connState
}

func (c *client) active() bool {
	return c.state != nil && !c.state.closed()
}

func (c *client) closeConn() {
	if c.state == nil {
		return
	}
	c.state.cancel()
	_ = c.state.quicConn.CloseWithError(0, "")
	_ = c.tr.Close()
	_ = c.pktConn.Close()
	c.state, c.tr, c.pktConn = nil, nil, nil
}

// connect returns the live connection, dialing a new one if needed. It must be
// called with c.lock held.
func (c *client) connect(ctx context.Context) (*connState, error) {
	if c.closed {
		return nil, errors.New("shadowquic: client is closed")
	}
	if c.active() {
		return c.state, nil
	}
	c.closeConn()

	p := c.quicParams
	if p == nil {
		p = &internet.QuicParams{BbrProfile: string(bbr.ProfileStandard)}
	}
	if p.DisableChromeParrot {
		return nil, errors.New("shadowquic: the client needs the Chrome parrot (JLS is built on uTLS); remove disableChromeParrot")
	}
	quicConfig := &quic.Config{
		ChromeParrot: true,
		JLSConfig: &quic.JLSConfig{
			User: &quic.JLSUser{Username: c.account.Username, Password: c.account.Password},
		},
		InitialStreamReceiveWindow:     p.InitStreamReceiveWindow,
		MaxStreamReceiveWindow:         p.MaxStreamReceiveWindow,
		InitialConnectionReceiveWindow: p.InitConnReceiveWindow,
		MaxConnectionReceiveWindow:     p.MaxConnReceiveWindow,
		MaxIdleTimeout:                 time.Duration(p.MaxIdleTimeout) * time.Second,
		KeepAlivePeriod:                time.Duration(p.KeepAlivePeriod) * time.Second,
		DisablePathMTUDiscovery:        p.DisablePathMtuDiscovery || (runtime.GOOS != "linux" && runtime.GOOS != "windows" && runtime.GOOS != "darwin"),
		EnableDatagrams:                true,
		MaxDatagramFrameSize:           maxDatagramFrameSize,
		MaxIncomingStreams:             maxIncomingStreams,
		MaxIncomingUniStreams:          maxIncomingStreams,
	}
	if quicConfig.MaxStreamReceiveWindow == 0 {
		quicConfig.MaxStreamReceiveWindow = 8388608
	}
	if quicConfig.MaxConnectionReceiveWindow == 0 {
		quicConfig.MaxConnectionReceiveWindow = 8388608 * 5 / 2
	}

	serverName := c.config.ServerName
	if serverName == "" && c.dest.Address.Family().IsDomain() {
		serverName = c.dest.Address.Domain()
	}
	if serverName == "" {
		return nil, errors.New("shadowquic: serverName is required when the server address is an IP")
	}
	// JLS authenticates the server; if that fails the certificate is verified
	// against the system roots, as a browser visiting the camouflage site would.
	tlsConfig := &gotls.Config{
		ServerName: serverName,
		NextProtos: c.config.alpn(),
	}

	var pktConn net.PacketConn
	var udpAddr net.Addr
	if c.finalMask != nil {
		conn, err := c.finalMask.DialUDP(ctx, c.dest)
		if err != nil {
			return nil, errors.New("shadowquic: failed to dial ", c.dest).Base(err)
		}
		pktConn = conn.(*net.PacketConnWrapper).PacketConn
		udpAddr = conn.RemoteAddr()
	} else {
		conn, err := internet.DialSystem(ctx, c.dest, c.socketConfig)
		if err != nil {
			return nil, errors.New("shadowquic: failed to dial ", c.dest).Base(err)
		}
		switch conn := conn.(type) {
		case *net.PacketConnWrapper:
			pktConn = conn.PacketConn
			udpAddr = conn.RemoteAddr()
		case *cnc.Connection:
			pktConn = &internet.FakePacketConn{Conn: conn}
			udpAddr = &net.UDPAddr{IP: []byte{0, 0, 0, 0}}
		default:
			_ = conn.Close()
			return nil, errors.New("shadowquic: unexpected connection type for ", c.dest)
		}
	}

	// Chrome uses zero-length source connection IDs.
	tr := &quic.Transport{
		Conn:                  pktConn,
		DisableGSO:            p.DisableGSO,
		ConnectionIDGenerator: quic.ZeroLengthConnectionIDGenerator{},
	}
	conn, err := tr.Dial(ctx, udpAddr, tlsConfig, quicConfig)
	if err != nil {
		_ = tr.Close()
		_ = pktConn.Close()
		if goerrors.Is(err, quic.ErrJLSAuthFailed) {
			return nil, errors.New("shadowquic: JLS authentication failed, check username, password and serverName").Base(err)
		}
		return nil, errors.New("shadowquic: failed to connect to ", c.dest).Base(err)
	}

	congestion.UseBBR(conn, bbr.Profile(p.BbrProfile))
	c.tr, c.pktConn = tr, pktConn
	c.state = newConnState(conn)
	go negotiateBrutalClient(c.state, p)
	return c.state, nil
}

// negotiateBrutalClient asks the server for Brutal through mihomo's extension
// and applies the result like the official Hysteria 2 client
// (apernet/hysteria core/client/client.go). It runs in the background so the
// connection is usable meanwhile. If the server does not answer (an official
// ShadowQUIC server does not know the extension), it falls back to Brutal at
// brutalUp when that is set.
func negotiateBrutalClient(state *connState, p *internet.QuicParams) {
	switch {
	case p.Congestion == "bbr" || p.Congestion == "reno":
		return
	case p.Congestion == "force-brutal" && p.BrutalUp > 0:
		congestion.UseBrutal(state.quicConn, p.BrutalUp, p.BrutalDisableLossCompensation)
	case p.BrutalUp == 0 && p.BrutalDown == 0:
		// No bandwidth known on either side, keep BBR.
		return
	}

	serverRx, rxAuto, err := requestBrutal(state, p.BrutalDown)
	if p.Congestion == "force-brutal" {
		return
	}
	if err != nil {
		errors.LogDebug(context.Background(), "shadowquic: brutal negotiation with ", state.quicConn.RemoteAddr(),
			" failed, using local brutalUp=", p.BrutalUp, " B/s: ", err)
		if p.BrutalUp > 0 {
			congestion.UseBrutal(state.quicConn, p.BrutalUp, p.BrutalDisableLossCompensation)
		}
		return
	}
	tx := decideBrutalClient(p, serverRx, rxAuto)
	if tx > 0 {
		congestion.UseBrutal(state.quicConn, tx, p.BrutalDisableLossCompensation)
	}
	errors.LogDebug(context.Background(), "shadowquic: brutal negotiation with ", state.quicConn.RemoteAddr(),
		": server rx=", serverRx, " B/s, rxAuto=", rxAuto, ", client brutal tx=", tx, " B/s (0 = not brutal)")
}

// decideBrutalClient returns the rate to send with Brutal, 0 for keeping the
// configured controller.
func decideBrutalClient(p *internet.QuicParams, serverRx uint64, rxAuto bool) uint64 {
	if rxAuto {
		return 0
	}
	tx := serverRx
	if tx == 0 || tx > p.BrutalUp {
		tx = p.BrutalUp
	}
	return tx
}

func requestBrutal(state *connState, rx uint64) (serverRx uint64, rxAuto bool, err error) {
	ctx, cancel := context.WithTimeout(state.ctx, brutalNegotiationTimeout)
	defer cancel()
	stream, err := state.quicConn.OpenStreamSync(ctx)
	if err != nil {
		return 0, false, err
	}
	defer func() {
		stream.CancelRead(0)
		_ = stream.Close()
	}()
	_ = stream.SetDeadline(time.Now().Add(brutalNegotiationTimeout))
	if err = WriteBrutalNegotiationRequest(stream, rx); err != nil {
		return 0, false, err
	}
	return ReadBrutalNegotiationResponse(stream)
}

func (c *client) lockCtx(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case c.lock <- struct{}{}:
		return nil
	}
}

func (c *client) unlock() { <-c.lock }

func (c *client) dialTCP(ctx context.Context) (stat.Connection, error) {
	if err := c.lockCtx(ctx); err != nil {
		return nil, err
	}
	state, err := c.connect(ctx)
	c.unlock()
	if err != nil {
		return nil, err
	}
	stream, err := state.quicConn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	return &StreamConn{
		stream: stream,
		local:  state.quicConn.LocalAddr(),
		remote: state.quicConn.RemoteAddr(),
	}, nil
}

func (c *client) dialUDP(ctx context.Context) (stat.Connection, error) {
	if err := c.lockCtx(ctx); err != nil {
		return nil, err
	}
	state, err := c.connect(ctx)
	c.unlock()
	if err != nil {
		return nil, err
	}
	stream, err := state.quicConn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	mode, command := udpModeDatagram, CommandAssociateDatagram
	if c.config.UdpOverStream {
		mode, command = udpModeStream, CommandAssociateStream
	}
	// The address is where the client binds; it has none, so 0.0.0.0:0.
	if err := WriteRequest(stream, command, net.UDPDestination(net.AnyIP, 0)); err != nil {
		stream.CancelRead(0)
		_ = stream.Close()
		return nil, err
	}
	return &PacketConn{
		assoc:  newAssociation(state, stream, mode),
		local:  state.quicConn.LocalAddr(),
		remote: state.quicConn.RemoteAddr(),
	}, nil
}

func (c *client) clean(force bool) {
	c.lock <- struct{}{}
	defer c.unlock()
	if force {
		c.closed = true
		c.closeConn()
	} else if c.state != nil && !c.active() {
		c.closeConn()
	}
}

type clientKey struct {
	dest     net.Destination
	settings *internet.MemoryStreamConfig
	account  account.MemoryAccount
}

var (
	clientsMu   sync.Mutex
	clients     = map[clientKey]*client{}
	cleanerOnce sync.Once
)

func cleanClients() {
	for range time.Tick(clientCleanupInterval) {
		clientsMu.Lock()
		snapshot := make(map[clientKey]*client, len(clients))
		for k, c := range clients {
			snapshot[k] = c
		}
		clientsMu.Unlock()
		for k, c := range snapshot {
			force := c.instance != nil && !c.instance.IsRunning()
			c.clean(force)
			if force {
				clientsMu.Lock()
				delete(clients, k)
				clientsMu.Unlock()
			}
		}
	}
}

// Dial opens a proxied TCP connection (a StreamConn) or, when the context asks
// for a datagram, a UDP association (a PacketConn). Only the shadowquic
// outbound calls it.
func Dial(ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig) (stat.Connection, error) {
	opts, ok := ctx.Value(dialKey{}).(dialOptions)
	if !ok || opts.account == nil {
		return nil, errors.New("shadowquic: the shadowquic transport only works with the shadowquic outbound")
	}
	dest.Network = net.Network_UDP
	cleanerOnce.Do(func() { go cleanClients() })

	key := clientKey{dest: dest, settings: streamSettings, account: *opts.account}
	clientsMu.Lock()
	c := clients[key]
	if c == nil {
		c = &client{
			lock:         make(chan struct{}, 1),
			instance:     core.FromContext(ctx),
			dest:         dest,
			account:      *opts.account,
			config:       streamSettings.ProtocolSettings.(*Config),
			socketConfig: streamSettings.SocketSettings,
			finalMask:    streamSettings.FinalMask,
			quicParams:   streamSettings.QuicParams,
		}
		clients[key] = c
	}
	clientsMu.Unlock()

	if opts.datagram {
		return c.dialUDP(ctx)
	}
	return c.dialTCP(ctx)
}

func init() {
	common.Must(internet.RegisterTransportDialer(protocolName, Dial))
}
