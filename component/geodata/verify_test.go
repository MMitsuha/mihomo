//go:build with_low_memory

package geodata_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/metacubex/mihomo/component/geodata"
	_ "github.com/metacubex/mihomo/component/geodata/memconservative"
	"github.com/metacubex/mihomo/component/geodata/router"
	C "github.com/metacubex/mihomo/constant"
	"google.golang.org/protobuf/proto"
)

func TestVerifyChecksFileWithoutCachingCNMatcher(t *testing.T) {
	home := C.Path.HomeDir()
	C.SetHomeDir(t.TempDir())
	t.Cleanup(func() { C.SetHomeDir(home); geodata.ClearGeoSiteCache(); geodata.ClearGeoIPCache() })
	tests := []struct {
		name string
		list proto.Message
	}{
		{C.GeositeName, &router.GeoSiteList{Entry: []*router.GeoSite{{CountryCode: "cn", Domain: []*router.Domain{{Type: router.Domain_Full, Value: "example.org"}}}}}},
		{C.GeoipName, &router.GeoIPList{Entry: []*router.GeoIP{{CountryCode: "CN", Cidr: []*router.CIDR{{Ip: []byte{192, 0, 2, 0}, Prefix: 24}}}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := proto.Marshal(tt.list)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(C.Path.HomeDir(), tt.name)
			check := func(data []byte, valid bool) {
				t.Helper()
				if err := os.WriteFile(path, data, 0600); err != nil {
					t.Fatal(err)
				}
				if err := geodata.VerifyDatabase(tt.name, data); (err == nil) != valid {
					t.Fatalf("VerifyDatabase returned %v (valid %v)", err, valid)
				}
				if tt.name != C.GeositeName {
					return
				}
				if err := geodata.Verify(tt.name); (err == nil) != valid {
					t.Fatalf("Verify returned %v (valid %v)", err, valid)
				}
			}
			check(data, true)
			// Unknown fields and country_code following its data are legal.
			reordered := []byte{0x0a, 8, 0x18, 7, 0x12, 0, 0x0a, 2, 'c', 'N', 0x35, 1, 2, 3, 4}
			check(reordered, true)
			// A good cached CN list must not hide a later truncated entry.
			check(append(data, 0x0a, 0x08), false)
			check(append(data, 0x0a, 0x06, 0x0a, 0x02, 'U', 'S', 0x12, 0x30), false)
			check([]byte{0x0a, 4, 0x0a, 2, 'U', 'S'}, false)
			check(nil, false)
		})
	}
}

func TestVerifyDownloadedDatabaseRejectsMalformedNestedRecord(t *testing.T) {
	for _, name := range []string{C.GeositeName, C.GeoipName} {
		// The record length fits the entry; its internal bytes field does not.
		if err := geodata.VerifyDatabase(name, []byte{0x0a, 8, 0x0a, 2, 'C', 'N', 0x12, 2, 0x12, 3}); err == nil {
			t.Fatalf("accepted malformed record in %s", name)
		}
	}
}
