package mobile

import (
	"strings"
	"testing"

	"github.com/yggdrasil-network/yggdrasil-go/src/config"
)

func TestBoth2Profile(t *testing.T) {
	key := strings.Repeat("a", 64)
	full := "tls://127.0.0.1:39761?key=" + key
	fresh := func() *config.NodeConfig {
		c := config.GenerateConfig()
		c.Peers = []string{full}
		c.AllowedPublicKeys = []string{key}
		c.MulticastInterfaces = nil
		c.Listen = nil
		c.InterfacePeers = nil
		c.IfMTU = 32768
		c.GroupPassword = "test-only"
		return c
	}
	if err := validateBoth2(fresh()); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*config.NodeConfig){
		"no pin":          func(c *config.NodeConfig) { c.AllowedPublicKeys = nil },
		"other key":       func(c *config.NodeConfig) { c.AllowedPublicKeys[0] = strings.Repeat("b", 64) },
		"other peer":      func(c *config.NodeConfig) { c.Peers = append(c.Peers, full) },
		"extra parameter": func(c *config.NodeConfig) { c.Peers[0] += "&key=" + key },
		"no password":     func(c *config.NodeConfig) { c.GroupPassword = "" },
		"other MTU":       func(c *config.NodeConfig) { c.IfMTU = 8192 },
		"listener":        func(c *config.NodeConfig) { c.Listen = []string{"tls://[::]:0"} },
		"discovery":       func(c *config.NodeConfig) { c.MulticastInterfaces = []config.MulticastInterfaceConfig{{Regex: ".*"}} },
		"interface peer":  func(c *config.NodeConfig) { c.InterfacePeers = map[string][]string{"lo0": {full}} },
		"non-TLS":         func(c *config.NodeConfig) { c.Peers[0] = strings.Replace(full, "tls:", "quic:", 1) },
		"port range":      func(c *config.NodeConfig) { c.Peers[0] = strings.Replace(full, "39761", "65536", 1) },
		"userinfo":        func(c *config.NodeConfig) { c.Peers[0] = strings.Replace(full, "//", "//name@", 1) },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			c := fresh()
			change(c)
			if validateBoth2(c) == nil {
				t.Fatal("accepted invalid profile")
			}
		})
	}
}

func TestBoth2RequiresInlineIdentity(t *testing.T) {
	for _, input := range []string{"{", "{}", `{"PrivateKey":"bad"}`, `{"privatekeypath":"ignored"}`, `{"PrivateKeyPath":"ignored"}`} {
		var node Yggdrasil
		if err := node.StartBoth2([]byte(input)); err == nil || node.config != nil {
			t.Fatal("invalid input reached the config loader")
		}
	}
}
