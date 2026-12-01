package shadowquic

import (
	"context"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/proxy/shadowquic/account"
	"github.com/xtls/xray-core/transport/internet"
)

const protocolName = "shadowquic"

type validatorKey struct{}

// ContextWithValidator hands the inbound's users to the transport listener,
// which needs them for JLS authentication during the QUIC handshake.
func ContextWithValidator(ctx context.Context, v *account.Validator) context.Context {
	return context.WithValue(ctx, validatorKey{}, v)
}

func ValidatorFromContext(ctx context.Context) *account.Validator {
	v, _ := ctx.Value(validatorKey{}).(*account.Validator)
	return v
}

// serverName is the SNI clients must send: the configured one, or else the
// host of the upstream when it is a domain.
func (c *Config) serverName() string {
	if c.ServerName != "" {
		return c.ServerName
	}
	host, _, err := net.SplitHostPort(c.Upstream)
	if err != nil {
		return ""
	}
	if net.ParseAddress(host).Family().IsDomain() {
		return host
	}
	return ""
}

func (c *Config) alpn() []string {
	if len(c.Alpn) > 0 {
		return c.Alpn
	}
	return []string{"h3"}
}

func init() {
	common.Must(internet.RegisterProtocolConfigCreator(protocolName, func() interface{} {
		return new(Config)
	}))
}
