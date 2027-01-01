package conf

import (
	"github.com/xtls/xray-core/proxy/gpux"
	"google.golang.org/protobuf/proto"
)

type GPUXClientConfig struct {
	Address    string `json:"address"`
	Port       uint32 `json:"port"`
	UdpPort    uint32 `json:"udpPort"`
	ServerName string `json:"serverName"`
	Password   string `json:"password"`
	UdpKey     string `json:"udpKey"`
	MTU        uint32 `json:"mtu"`
}

func (c *GPUXClientConfig) Build() (proto.Message, error) {
	v := &gpux.ClientConfig{Address: c.Address, Port: c.Port, UdpPort: c.UdpPort,
		ServerName: c.ServerName, Password: c.Password, UdpKey: c.UdpKey, Mtu: c.MTU}
	if err := gpux.Validate(v); err != nil {
		return nil, err
	}
	return v, nil
}
