package shadowquic

import (
	"context"
	gotls "crypto/tls"
	gonet "net"
	"runtime"
	"time"

	"github.com/apernet/quic-go"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/proxy/shadowquic/account"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion/bbr"
)

const (
	requestTimeout       = 10 * time.Second
	maxDatagramFrameSize = 1400
	maxIncomingStreams   = 1 << 16
)

type Listener struct {
	validator  *account.Validator
	quicParams *internet.QuicParams
	addConn    internet.ConnHandler

	pktConn gonet.PacketConn
	tr      *quic.Transport
	accept  func(context.Context) (*quic.Conn, error)
	close   func() error
}

func (l *Listener) Addr() net.Addr {
	return l.pktConn.LocalAddr()
}

func (l *Listener) Close() error {
	return errors.Combine(l.close(), l.tr.Close(), l.pktConn.Close())
}

func (l *Listener) keepAccepting() {
	for {
		conn, err := l.accept(context.Background())
		if err != nil {
			if err != quic.ErrServerClosed {
				errors.LogErrorInner(context.Background(), err, "failed to serve shadowquic")
			}
			return
		}
		go l.handleConn(conn)
	}
}

func (l *Listener) handleConn(conn *quic.Conn) {
	// JLS authenticates the ClientHello before a connection is accepted;
	// clients that fail are forwarded to the upstream and never reach here.
	jls := conn.ConnectionState().JLS
	var user *protocol.MemoryUser
	if jls.Status == quic.JLSAuthenticated {
		user = l.validator.Get(jls.User)
	}
	if user == nil {
		errors.LogWarning(context.Background(), "shadowquic: unknown user ", jls.User, " from ", conn.RemoteAddr())
		_ = conn.CloseWithError(0, "")
		return
	}

	go func() {
		select {
		case <-conn.HandshakeComplete():
			errors.LogDebug(context.Background(), "shadowquic: ", conn.RemoteAddr(), " authenticated as ", jls.User,
				", 0-RTT: ", conn.ConnectionState().Used0RTT)
		case <-conn.Context().Done():
		}
	}()
	l.setInitialCongestion(conn)
	state := newConnState(conn)
	for {
		stream, err := conn.AcceptStream(state.ctx)
		if err != nil {
			state.cancel()
			return
		}
		go l.handleStream(state, user, stream)
	}
}

func (l *Listener) handleStream(state *connState, user *protocol.MemoryUser, stream *quic.Stream) {
	_ = stream.SetReadDeadline(time.Now().Add(requestTimeout))
	command, err := ReadCommand(stream)
	if err != nil {
		stream.CancelRead(0)
		_ = stream.Close()
		return
	}
	conn := state.quicConn
	switch command {
	case CommandConnect:
		target, err := ReadAddr(stream, net.Network_TCP)
		if err != nil {
			stream.CancelRead(0)
			_ = stream.Close()
			return
		}
		_ = stream.SetReadDeadline(time.Time{})
		l.addConn(&StreamConn{
			stream: stream,
			local:  conn.LocalAddr(),
			remote: conn.RemoteAddr(),
			target: target,
			user:   user,
		})
	case CommandAssociateDatagram, CommandAssociateStream:
		// The address is where the client binds locally, not a destination.
		if _, err := ReadAddr(stream, net.Network_UDP); err != nil {
			stream.CancelRead(0)
			_ = stream.Close()
			return
		}
		_ = stream.SetReadDeadline(time.Time{})
		mode := udpModeDatagram
		if command == CommandAssociateStream {
			mode = udpModeStream
		}
		l.addConn(&PacketConn{
			assoc:  newAssociation(state, stream, mode),
			local:  conn.LocalAddr(),
			remote: conn.RemoteAddr(),
			user:   user,
		})
	case CommandExtension:
		l.handleExtension(state, stream)
	default:
		// Bind and SunnyQUIC authentication are not supported.
		stream.CancelRead(0)
		_ = stream.Close()
	}
}

func (l *Listener) handleExtension(state *connState, stream *quic.Stream) {
	defer func() {
		stream.CancelRead(0)
		_ = stream.Close()
	}()
	opcode, err := ReadExtensionOpcode(stream)
	if err != nil {
		return
	}
	switch opcode {
	case extensionOpcodeMihomoBrutal:
		rx, err := ReadBrutalNegotiationRequest(stream)
		if err != nil {
			return
		}
		tx, rxAuto := l.negotiateBrutal(state.quicConn, rx)
		errors.LogDebug(context.Background(), "shadowquic: brutal negotiation from ", state.quicConn.RemoteAddr(),
			": client rx=", rx, " B/s, server brutal tx=", tx, " B/s (0 = not brutal), server rx=", l.quicParams.BrutalDown,
			" B/s, rxAuto=", rxAuto)
		_ = WriteBrutalNegotiationResponse(stream, l.quicParams.BrutalDown, rxAuto)
	case extensionOpcodeConn:
		var sub [1]byte
		if _, err := stream.Read(sub[:]); err != nil {
			return
		}
		if sub[0] == extensionConnGetStats {
			_ = writeExtensionConnStats(stream, state.quicConn)
		} else {
			_ = writeExtensionNotAvailable(stream)
		}
	default:
		// User management is deliberately unsupported: the reference server
		// grants it to every username starting with "admin".
		_ = writeExtensionNotAvailable(stream)
	}
}

// setInitialCongestion applies the configured controller before any
// negotiation: BBR unless "reno", or Brutal at brutalUp for "force-brutal".
func (l *Listener) setInitialCongestion(conn *quic.Conn) {
	p := l.quicParams
	switch {
	case p.Congestion == "reno":
	case p.Congestion == "force-brutal" && p.BrutalUp > 0:
		congestion.UseBrutal(conn, p.BrutalUp, p.BrutalDisableLossCompensation)
	default:
		congestion.UseBBR(conn, bbr.Profile(p.BbrProfile))
	}
}

// negotiateBrutal answers mihomo's Brutal negotiation. clientRx is the
// bandwidth the client wants to receive. It returns the rate this side now
// sends with Brutal (0 when it does not) and rxAuto.
//
//   - "" or "brutal": as Xray's Hysteria 2 server, Brutal needs both a
//     brutalUp here and an rx from the client, and sends at the smaller one;
//     brutalUp is the cap that keeps a client from claiming more than this
//     server's uplink. Otherwise BBR.
//   - "bbr" or "reno": like the official server's ignoreClientBandwidth. This
//     side keeps its controller and answers rxAuto, so the client does not
//     send with Brutal either.
//   - "force-brutal": keep sending at brutalUp whatever the client asks.
//
// rxAuto only reflects the "bbr"/"reno" choice; it is not set just because
// this side did not pick Brutal for one connection, so the client still
// decides its own upload.
func (l *Listener) negotiateBrutal(conn *quic.Conn, clientRx uint64) (tx uint64, rxAuto bool) {
	tx, rxAuto, reconfigure := decideBrutal(l.quicParams, clientRx)
	if reconfigure {
		if tx > 0 {
			congestion.UseBrutal(conn, tx, l.quicParams.BrutalDisableLossCompensation)
		} else {
			congestion.UseBBR(conn, bbr.Profile(l.quicParams.BbrProfile))
		}
	}
	return tx, rxAuto
}

// decideBrutal is the decision part of negotiateBrutal. reconfigure reports
// whether the connection's controller changes (to Brutal at tx, or to BBR
// when tx is 0); otherwise it keeps the one setInitialCongestion chose.
func decideBrutal(p *internet.QuicParams, clientRx uint64) (tx uint64, rxAuto, reconfigure bool) {
	switch p.Congestion {
	case "bbr", "reno":
		return 0, true, false
	case "force-brutal":
		return p.BrutalUp, false, false
	default:
		if p.BrutalUp == 0 || clientRx == 0 {
			return 0, false, true
		}
		return min(p.BrutalUp, clientRx), false, true
	}
}

func Listen(ctx context.Context, address net.Address, port net.Port, streamSettings *internet.MemoryStreamConfig, handler internet.ConnHandler) (internet.Listener, error) {
	if address.Family().IsDomain() {
		return nil, errors.New("shadowquic: listen address is a domain")
	}
	config := streamSettings.ProtocolSettings.(*Config)
	if config.Upstream == "" {
		return nil, errors.New("shadowquic: upstream is required, it is where unauthenticated clients are sent")
	}
	validator := ValidatorFromContext(ctx)
	if validator == nil {
		return nil, errors.New("shadowquic: the shadowquic transport only works with the shadowquic inbound")
	}

	serverName := config.serverName()
	certName := serverName
	if certName == "" {
		certName = "localhost"
	}
	// JLS authenticates the server, so this certificate only carries the TLS
	// handshake; the client does not verify it.
	c, err := cert.Generate(nil, cert.DNSNames(certName), cert.CommonName(certName))
	if err != nil {
		return nil, errors.New("shadowquic: failed to generate certificate").Base(err)
	}
	certPEM, keyPEM := c.ToPEM()
	keyPair, err := gotls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	tlsConfig := &gotls.Config{
		Certificates: []gotls.Certificate{keyPair},
		NextProtos:   config.alpn(),
	}

	quicParams := streamSettings.QuicParams
	if quicParams == nil {
		quicParams = &internet.QuicParams{BbrProfile: string(bbr.ProfileStandard)}
	}

	quicConfig := &quic.Config{
		JLSConfig: &quic.JLSConfig{
			GetUsers: func() []quic.JLSUser {
				accounts := validator.Credentials()
				users := make([]quic.JLSUser, len(accounts))
				for i, a := range accounts {
					users[i] = quic.JLSUser{Username: a.Username, Password: a.Password}
				}
				return users
			},
			ServerName:   serverName,
			UpstreamAddr: config.Upstream,
			RateLimit:    config.RateLimit,
			PacketDialer: dialUpstream,
		},
		InitialStreamReceiveWindow:     quicParams.InitStreamReceiveWindow,
		MaxStreamReceiveWindow:         quicParams.MaxStreamReceiveWindow,
		InitialConnectionReceiveWindow: quicParams.InitConnReceiveWindow,
		MaxConnectionReceiveWindow:     quicParams.MaxConnReceiveWindow,
		MaxIdleTimeout:                 time.Duration(quicParams.MaxIdleTimeout) * time.Second,
		MaxIncomingStreams:             quicParams.MaxIncomingStreams,
		MaxIncomingUniStreams:          quicParams.MaxIncomingStreams,
		DisablePathMTUDiscovery:        quicParams.DisablePathMtuDiscovery || (runtime.GOOS != "linux" && runtime.GOOS != "windows" && runtime.GOOS != "darwin"),
		EnableDatagrams:                true,
		MaxDatagramFrameSize:           maxDatagramFrameSize,
		Allow0RTT:                      config.ZeroRtt,
	}
	if quicConfig.InitialStreamReceiveWindow == 0 {
		quicConfig.InitialStreamReceiveWindow = 8388608
	}
	if quicConfig.MaxStreamReceiveWindow == 0 {
		quicConfig.MaxStreamReceiveWindow = 8388608
	}
	if quicConfig.InitialConnectionReceiveWindow == 0 {
		quicConfig.InitialConnectionReceiveWindow = 8388608 * 5 / 2
	}
	if quicConfig.MaxConnectionReceiveWindow == 0 {
		quicConfig.MaxConnectionReceiveWindow = 8388608 * 5 / 2
	}
	if quicConfig.MaxIdleTimeout == 0 {
		quicConfig.MaxIdleTimeout = 30 * time.Second
	}
	if quicConfig.MaxIncomingStreams == 0 {
		quicConfig.MaxIncomingStreams = maxIncomingStreams
		quicConfig.MaxIncomingUniStreams = maxIncomingStreams
	}

	var pktConn gonet.PacketConn
	if streamSettings.FinalMask != nil {
		pktConn, err = streamSettings.FinalMask.ListenPacket(context.Background(), &net.UDPAddr{IP: address.IP(), Port: int(port)})
	} else {
		pktConn, err = internet.ListenSystemPacket(context.Background(), &net.UDPAddr{IP: address.IP(), Port: int(port)}, streamSettings.SocketSettings)
	}
	if err != nil {
		return nil, err
	}

	// No StatelessResetKey: unmatched packets go to the upstream instead of
	// being answered with a reset that would reveal this server.
	tr := &quic.Transport{Conn: pktConn, DisableGSO: quicParams.DisableGSO}
	l := &Listener{
		validator:  validator,
		quicParams: quicParams,
		addConn:    handler,
		pktConn:    pktConn,
		tr:         tr,
	}
	if config.ZeroRtt {
		ln, err := tr.ListenEarly(tlsConfig, quicConfig)
		if err != nil {
			_ = tr.Close()
			_ = pktConn.Close()
			return nil, err
		}
		l.accept, l.close = ln.Accept, ln.Close
	} else {
		ln, err := tr.Listen(tlsConfig, quicConfig)
		if err != nil {
			_ = tr.Close()
			_ = pktConn.Close()
			return nil, err
		}
		l.accept, l.close = ln.Accept, ln.Close
	}

	go l.keepAccepting()
	return l, nil
}

// dialUpstream opens the socket used to forward one unauthenticated client to
// the camouflage server.
func dialUpstream(_ context.Context, network, address string) (gonet.PacketConn, gonet.Addr, error) {
	raddr, err := gonet.ResolveUDPAddr(network, address)
	if err != nil {
		return nil, nil, errors.New("shadowquic: failed to resolve upstream ", address).Base(err)
	}
	pc, err := gonet.ListenUDP(network, nil)
	if err != nil {
		return nil, nil, err
	}
	return pc, raddr, nil
}

func init() {
	common.Must(internet.RegisterTransportListener(protocolName, Listen))
}
