package memconservative

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/metacubex/mihomo/component/geodata/router"
	C "github.com/metacubex/mihomo/constant"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func TestVisitGeoSiteReadsCanonicalAndReorderedFields(t *testing.T) {
	domain := &router.Domain{Type: router.Domain_Domain, Value: "root.example", Attribute: []*router.Domain_Attribute{{Key: "test"}}}
	d, err := proto.Marshal(domain)
	if err != nil {
		t.Fatal(err)
	}
	code := protowire.AppendString(protowire.AppendTag(nil, 1, protowire.BytesType), "TEST")
	record := protowire.AppendBytes(protowire.AppendTag(nil, 2, protowire.BytesType), d)
	unknown := protowire.AppendVarint(protowire.AppendTag(nil, 42, protowire.VarintType), 77)
	for _, tc := range []struct {
		name string
		site []byte
	}{{"canonical", append(append(code, unknown...), record...)}, {"reordered", append(record, code...)}} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			defer C.SetHomeDir(C.Path.HomeDir())
			C.SetHomeDir(dir)
			path := filepath.Join(dir, "geosite.dat")
			data := protowire.AppendBytes(protowire.AppendTag(nil, 1, protowire.BytesType), tc.site)
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			visitor := memConservativeLoader{}
			count := 0
			err := visitor.VisitGeoSite("geosite.dat", "test", func(got *router.Domain) error {
				count++
				if !proto.Equal(domain, got) {
					t.Fatalf("got domain %v, want %v", got, domain)
				}
				return nil
			})
			if err != nil || count != 1 {
				t.Fatalf("visited %d domains: %v", count, err)
			}
		})
	}
}
