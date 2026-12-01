package shadowquic

import (
	"testing"

	"github.com/xtls/xray-core/transport/internet"
)

// Server side: the rules of Xray's Hysteria 2 server, plus "bbr"/"reno" as
// ignoreClientBandwidth.
func TestDecideBrutal(t *testing.T) {
	const mbps = 1_000_000 / 8
	for _, c := range []struct {
		name        string
		params      *internet.QuicParams
		clientRx    uint64
		tx          uint64
		rxAuto      bool
		reconfigure bool
	}{
		{"no brutalUp: BBR even if the client asks", &internet.QuicParams{}, 300 * mbps, 0, false, true},
		{"brutal without brutalUp: BBR", &internet.QuicParams{Congestion: "brutal"}, 300 * mbps, 0, false, true},
		{"brutalUp caps the client's rx", &internet.QuicParams{BrutalUp: 100 * mbps}, 300 * mbps, 100 * mbps, false, true},
		{"brutalUp above the client's rx", &internet.QuicParams{BrutalUp: 500 * mbps}, 300 * mbps, 300 * mbps, false, true},
		{"client sends no rx: BBR, still no rxAuto", &internet.QuicParams{BrutalUp: 100 * mbps}, 0, 0, false, true},
		{"bbr ignores the client", &internet.QuicParams{Congestion: "bbr", BrutalUp: 100 * mbps}, 300 * mbps, 0, true, false},
		{"reno ignores the client", &internet.QuicParams{Congestion: "reno"}, 300 * mbps, 0, true, false},
		{"force-brutal keeps brutalUp", &internet.QuicParams{Congestion: "force-brutal", BrutalUp: 100 * mbps}, 300 * mbps, 100 * mbps, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			tx, rxAuto, reconfigure := decideBrutal(c.params, c.clientRx)
			if tx != c.tx || rxAuto != c.rxAuto || reconfigure != c.reconfigure {
				t.Fatalf("got tx=%d rxAuto=%v reconfigure=%v, want tx=%d rxAuto=%v reconfigure=%v",
					tx, rxAuto, reconfigure, c.tx, c.rxAuto, c.reconfigure)
			}
		})
	}
}

// The cases mirror apernet/hysteria core/client/client.go.
func TestDecideBrutalClient(t *testing.T) {
	const mbps = 1_000_000 / 8
	for _, c := range []struct {
		name     string
		params   *internet.QuicParams
		serverRx uint64
		rxAuto   bool
		tx       uint64
	}{
		{"server has no limit: own brutalUp", &internet.QuicParams{BrutalUp: 50 * mbps}, 0, false, 50 * mbps},
		{"server rx below brutalUp", &internet.QuicParams{BrutalUp: 50 * mbps}, 20 * mbps, false, 20 * mbps},
		{"server rx above brutalUp", &internet.QuicParams{BrutalUp: 50 * mbps}, 200 * mbps, false, 50 * mbps},
		{"server asks for rxAuto", &internet.QuicParams{BrutalUp: 50 * mbps}, 100 * mbps, true, 0},
		{"no brutalUp and no server limit", &internet.QuicParams{}, 0, false, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			if tx := decideBrutalClient(c.params, c.serverRx, c.rxAuto); tx != c.tx {
				t.Fatalf("got tx=%d, want %d", tx, c.tx)
			}
		})
	}
}
