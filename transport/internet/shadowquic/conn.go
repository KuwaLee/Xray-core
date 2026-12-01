package shadowquic

import (
	"sync"
	"time"

	"github.com/apernet/quic-go"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
)

// StreamConn is a proxied TCP connection carried by one bidirectional stream.
type StreamConn struct {
	stream *quic.Stream
	local  net.Addr
	remote net.Addr
	target net.Destination
	user   *protocol.MemoryUser

	writeMu   sync.Mutex
	closeOnce sync.Once
	closeErr  error
}

// Target is the destination requested by the client.
func (c *StreamConn) Target() net.Destination    { return c.target }
func (c *StreamConn) User() *protocol.MemoryUser { return c.user }

func (c *StreamConn) Read(b []byte) (int, error) { return c.stream.Read(b) }

func (c *StreamConn) Write(b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.stream.Write(b)
}

func (c *StreamConn) Close() error {
	c.closeOnce.Do(func() {
		_ = c.stream.SetWriteDeadline(time.Now())
		c.writeMu.Lock()
		defer c.writeMu.Unlock()
		c.stream.CancelRead(0)
		c.closeErr = c.stream.Close()
	})
	return c.closeErr
}

func (c *StreamConn) LocalAddr() net.Addr                { return c.local }
func (c *StreamConn) RemoteAddr() net.Addr               { return c.remote }
func (c *StreamConn) SetDeadline(t time.Time) error      { return c.stream.SetDeadline(t) }
func (c *StreamConn) SetReadDeadline(t time.Time) error  { return c.stream.SetReadDeadline(t) }
func (c *StreamConn) SetWriteDeadline(t time.Time) error { return c.stream.SetWriteDeadline(t) }

var errPacketConnIO = errors.New("shadowquic: use ReadPacket/WritePacket on a UDP association")

// PacketConn is a UDP association. Every packet carries its own destination,
// so use ReadPacket and WritePacket; Read and Write are not supported.
type PacketConn struct {
	assoc  *association
	local  net.Addr
	remote net.Addr
	user   *protocol.MemoryUser
}

func (c *PacketConn) User() *protocol.MemoryUser { return c.user }

// ReadPacket returns the next payload sent by the client and its destination.
func (c *PacketConn) ReadPacket() ([]byte, net.Destination, error) {
	return c.assoc.ReadPacket()
}

// WritePacket sends payload to the client as coming from source.
func (c *PacketConn) WritePacket(payload []byte, source net.Destination) error {
	return c.assoc.WritePacket(payload, source)
}

func (c *PacketConn) Read([]byte) (int, error)         { return 0, errPacketConnIO }
func (c *PacketConn) Write([]byte) (int, error)        { return 0, errPacketConnIO }
func (c *PacketConn) Close() error                     { return c.assoc.Close() }
func (c *PacketConn) LocalAddr() net.Addr              { return c.local }
func (c *PacketConn) RemoteAddr() net.Addr             { return c.remote }
func (c *PacketConn) SetDeadline(time.Time) error      { return nil }
func (c *PacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *PacketConn) SetWriteDeadline(time.Time) error { return nil }
