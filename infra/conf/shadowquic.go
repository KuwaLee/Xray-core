package conf

import (
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/proxy/shadowquic"
	"github.com/xtls/xray-core/proxy/shadowquic/account"
	shadowquic_transport "github.com/xtls/xray-core/transport/internet/shadowquic"
	"google.golang.org/protobuf/proto"
)

type ShadowquicUserConfig struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Level    uint32 `json:"level"`
	Email    string `json:"email"`
}

type ShadowquicServerConfig struct {
	Users   []*ShadowquicUserConfig `json:"users"`
	Clients []*ShadowquicUserConfig `json:"clients"`
}

func (c *ShadowquicServerConfig) Build() (proto.Message, error) {
	if c.Clients != nil {
		c.Users = c.Clients
	}
	config := new(shadowquic.ServerConfig)
	seen := make(map[string]struct{}, len(c.Users))
	for _, user := range c.Users {
		if user.Username == "" {
			return nil, errors.New("shadowquic: a user has no username")
		}
		if _, dup := seen[user.Username]; dup {
			return nil, errors.New("shadowquic: duplicate username ", user.Username)
		}
		seen[user.Username] = struct{}{}
		config.Users = append(config.Users, &protocol.User{
			Email: user.Email,
			Level: user.Level,
			Account: serial.ToTypedMessage(&account.Account{
				Username: user.Username,
				Password: user.Password,
			}),
		})
	}
	return config, nil
}

// ShadowquicClientConfig is the outbound's settings: the server and the user
// to log in as.
type ShadowquicClientConfig struct {
	Address  *Address `json:"address"`
	Port     uint16   `json:"port"`
	Username string   `json:"username"`
	Password string   `json:"password"`
	Level    uint32   `json:"level"`
	Email    string   `json:"email"`
}

func (c *ShadowquicClientConfig) Build() (proto.Message, error) {
	if c.Address == nil {
		return nil, errors.New("shadowquic: server address is not set")
	}
	if c.Port == 0 {
		return nil, errors.New("shadowquic: server port is not set")
	}
	if c.Username == "" {
		return nil, errors.New("shadowquic: username is not set")
	}
	return &shadowquic.ClientConfig{
		Server: &protocol.ServerEndpoint{
			Address: c.Address.Build(),
			Port:    uint32(c.Port),
			User: &protocol.User{
				Level: c.Level,
				Email: c.Email,
				Account: serial.ToTypedMessage(&account.Account{
					Username: c.Username,
					Password: c.Password,
				}),
			},
		},
	}, nil
}

// ShadowquicConfig is streamSettings.shadowquicSettings.
type ShadowquicConfig struct {
	Upstream      string   `json:"upstream"`
	ServerName    string   `json:"serverName"`
	RateLimit     uint64   `json:"rateLimit"`
	Alpn          []string `json:"alpn"`
	ZeroRtt       bool     `json:"zeroRtt"`
	UdpOverStream bool     `json:"udpOverStream"`
}

func (c *ShadowquicConfig) Build() (proto.Message, error) {
	return &shadowquic_transport.Config{
		Upstream:      c.Upstream,
		ServerName:    c.ServerName,
		RateLimit:     c.RateLimit,
		Alpn:          c.Alpn,
		ZeroRtt:       c.ZeroRtt,
		UdpOverStream: c.UdpOverStream,
	}, nil
}
