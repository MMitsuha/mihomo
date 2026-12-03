package provider

import (
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/metacubex/mihomo/common/yaml"
	"github.com/stretchr/testify/require"
)

func TestProviderPayloadOverrideIsolated(t *testing.T) {
	for _, vehicle := range []string{"inline", "http", "file"} {
		t.Run(vehicle, func(t *testing.T) {
			var mapping map[string]any
			err := yaml.Unmarshal([]byte(`
path: providers/example.yaml
url: https://example.org/nodes
filter: '^keep'
dialer-proxy: upstream
override:
  additional-prefix: 'site-'
  override-expr:
    - '.extra.labels[0] = "updated"'
    - '.name = .name + "-" + .extra.labels[0]'
payload:
  - {name: skip, type: socks5, server: example.org, port: 443}
  - {name: keep, type: socks5, server: example.org, port: 443, extra: {labels: [original]}}
  - {name: keep, type: socks5, server: example.org, port: 444}
`), &mapping)
			require.NoError(t, err)
			mapping["type"] = vehicle
			original, err := yaml.Marshal(mapping)
			require.NoError(t, err)
			pd, err := ParseProxyProvider("test", mapping, nil)
			require.NoError(t, err)
			defer pd.(io.Closer).Close()
			require.Len(t, pd.Proxies(), 1)
			require.Equal(t, "site-keep-updated", pd.Proxies()[0].Name())
			after, err := yaml.Marshal(mapping)
			require.NoError(t, err)
			require.Equal(t, string(original), string(after))
		})
	}
}

func TestProviderPayloadYAMLNormalization(t *testing.T) {
	// A programmatic caller can pass a typed string slice. YAML decodes it
	// into the generic sequence used by override expressions.
	node := map[string]any{"name": "node", "type": "socks5", "server": "example.org", "port": 443, "labels": []string{"blue"}}
	mapping := map[string]any{
		"type": "inline", "payload": []map[string]any{node},
		"override": map[string]any{"override-expr": []string{`.name = .name + "-" + .labels[0]`}},
	}
	pd, err := ParseProxyProvider("test", mapping, nil)
	require.NoError(t, err)
	defer pd.(io.Closer).Close()
	require.Equal(t, "node-blue", pd.Proxies()[0].Name())
	require.Equal(t, "node", node["name"])
}

func TestEmptyProviderPayload(t *testing.T) {
	_, err := ParseProxyProvider("test", map[string]any{"type": "inline"}, nil)
	require.EqualError(t, err, "file doesn't have any proxy")
	pd, err := ParseProxyProvider("test", map[string]any{"type": "http", "url": "https://example.org/nodes"}, nil)
	require.NoError(t, err)
	defer pd.(io.Closer).Close()
	require.Empty(t, pd.Proxies())
}

func BenchmarkInlineProviderFromYAML(b *testing.B) {
	var source strings.Builder
	source.WriteString("type: inline\npayload:\n")
	for i := 0; i < 1000; i++ {
		fmt.Fprintf(&source, "  - {type: ss, name: node-%04d, server: node.example, port: 443, cipher: aes-128-gcm, password: sample}\n", i)
	}
	data := []byte(source.String())
	b.ReportAllocs()
	for b.Loop() {
		var mapping map[string]any
		if err := yaml.Unmarshal(data, &mapping); err != nil {
			b.Fatal(err)
		}
		pd, err := ParseProxyProvider("bench", mapping, nil)
		if err != nil {
			b.Fatal(err)
		}
		if pd.Count() != 1000 {
			b.Fatalf("parsed %d nodes", pd.Count())
		}
		pd.(io.Closer).Close()
	}
}
