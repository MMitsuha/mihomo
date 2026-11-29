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

func TestGeoSiteMatcherPreservesRecordsAndAttributes(t *testing.T) {
	defer C.SetHomeDir(C.Path.HomeDir())
	C.SetHomeDir(t.TempDir())
	geodata.ClearGeoSiteCache()
	t.Cleanup(geodata.ClearGeoSiteCache)

	data, err := proto.Marshal(&router.GeoSiteList{Entry: []*router.GeoSite{
		{CountryCode: "TEST", Domain: []*router.Domain{
			{Type: router.Domain_Full, Value: "full.example"},
			{Type: router.Domain_Domain, Value: "root.example", Attribute: []*router.Domain_Attribute{{Key: "mobile"}}},
			{Type: router.Domain_Regex, Value: "^a[0-9]+$"},
			{Type: router.Domain_Plain, Value: "fragment"},
		}},
		{CountryCode: "BAD", Domain: []*router.Domain{{Type: router.Domain_Regex, Value: "["}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(C.Path.HomeDir(), C.GeositeName), data, 0600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		key             string
		count           int
		matched, missed []string
	}{
		{"test", 4, []string{"full.example", "sub.root.example", "a42", "has-fragment"}, []string{"sub.full.example", "absent"}},
		{"test@MOBILE", 1, []string{"sub.root.example"}, []string{"full.example", "a42"}},
		{"!test@mobile", 1, []string{"full.example"}, []string{"root.example"}},
		{"test@absent", 0, nil, []string{"root.example", "full.example"}},
	} {
		t.Run(tc.key, func(t *testing.T) {
			matcher, err := geodata.LoadGeoSiteMatcher(tc.key)
			if err != nil {
				t.Fatal(err)
			}
			if matcher.Count() != tc.count {
				t.Fatalf("count = %d, want %d", matcher.Count(), tc.count)
			}
			for _, domain := range tc.matched {
				if !matcher.ApplyDomain(domain) {
					t.Errorf("missing match for %q", domain)
				}
			}
			for _, domain := range tc.missed {
				if matcher.ApplyDomain(domain) {
					t.Errorf("unexpected match for %q", domain)
				}
			}
		})
	}
	if _, err := geodata.LoadGeoSiteMatcher("bad"); err == nil {
		t.Fatal("accepted invalid regex")
	}
}
