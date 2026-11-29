//go:build with_low_memory

package memconservative

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/metacubex/mihomo/component/geodata/router"
	"google.golang.org/protobuf/proto"

	C "github.com/metacubex/mihomo/constant"
	"google.golang.org/protobuf/encoding/protowire"
)

func TestLowMemoryIPRejectsTruncatedLengthWithoutLargeAllocations(t *testing.T) {
	defer C.SetHomeDir(C.Path.HomeDir())
	C.SetHomeDir(t.TempDir())
	// Top-level claims more bytes than can fit in an int64. The identifier
	// itself is well formed and matches the requested list.
	data := protowire.AppendVarint([]byte{0x0a}, 1<<63)
	data = append(data, 0x0a, 2, 'C', 'N')
	if err := os.WriteFile(filepath.Join(C.Path.HomeDir(), "geoip.dat"), data, 0600); err != nil {
		t.Fatal(err)
	}
	_, err := newMemConservativeLoader().LoadIPByPath("geoip.dat", "cn")
	if err == nil {
		t.Fatal("accepted truncated entry")
	}
}

func TestLowMemoryLoadReorderedIPAndSiteEntries(t *testing.T) {
	defer C.SetHomeDir(C.Path.HomeDir())
	C.SetHomeDir(t.TempDir())
	const list = "test"
	loader := newMemConservativeLoader()
	cidr := &router.CIDR{Ip: []byte{192, 0, 2, 0}, Prefix: 24}
	domain := &router.Domain{Type: router.Domain_Full, Value: "test.example"}
	for _, tc := range []struct {
		file  string
		value proto.Message
		load  func() (proto.Message, error)
	}{
		{"geoip.dat", cidr, func() (proto.Message, error) {
			records, err := loader.LoadIPByPath("geoip.dat", list)
			if err != nil || len(records) != 1 {
				return nil, err
			}
			return records[0], nil
		}},
		{"geosite.dat", domain, func() (proto.Message, error) {
			records, err := loader.LoadSiteByPath("geosite.dat", list)
			if err != nil || len(records) != 1 {
				return nil, err
			}
			return records[0], nil
		}},
	} {
		t.Run(tc.file, func(t *testing.T) {
			value, err := proto.Marshal(tc.value)
			if err != nil {
				t.Fatal(err)
			}
			entry := protowire.AppendBytes(protowire.AppendTag(nil, 2, protowire.BytesType), value)
			entry = protowire.AppendString(protowire.AppendTag(entry, 1, protowire.BytesType), "TEST")
			data := protowire.AppendBytes(protowire.AppendTag(nil, 1, protowire.BytesType), entry)
			if err := os.WriteFile(filepath.Join(C.Path.HomeDir(), tc.file), data, 0600); err != nil {
				t.Fatal(err)
			}
			got, err := tc.load()
			if err != nil || !proto.Equal(got, tc.value) {
				t.Fatalf("got %v, %v; want %v", got, err, tc.value)
			}
		})
	}
}
