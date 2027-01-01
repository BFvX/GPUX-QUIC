// Offline validation using the same config loader as the shipping Xray core.
// No listeners or TUN devices are created.
package main

import (
	"fmt"
	"os"

	"github.com/xtls/xray-core/infra/conf/serial"
	"github.com/xtls/xray-core/proxy/gpux"
)

func main() {
	for _, path := range os.Args[1:] {
		f, err := os.Open(path)
		if err != nil {
			panic(err)
		}
		config, err := serial.LoadJSONConfig(f)
		f.Close()
		if err != nil {
			panic(err)
		}
		found := false
		for _, ob := range config.Outbound {
			message, err := ob.ProxySettings.GetInstance()
			if err != nil {
				panic(err)
			}
			if target, ok := message.(*gpux.ClientConfig); ok {
				if err := gpux.Validate(target); err != nil {
					panic(err)
				}
				found = true
			}
		}
		if !found {
			panic("missing GPUX outbound")
		}
		fmt.Printf("Parsed GPUX configuration, %d inbounds and %d outbounds.\n", len(config.Inbound), len(config.Outbound))
	}
}
