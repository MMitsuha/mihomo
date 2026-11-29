package geodata

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/metacubex/mihomo/component/geodata/router"
	"github.com/metacubex/mihomo/component/trie"
	C "github.com/metacubex/mihomo/constant"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

// Verify the CN rules used by the existing integrity check, without building
// a routing index that the active configuration might never use.
func verifySiteFile(name string) error {
	file, err := os.Open(C.Path.GetAssetLocation(name))
	if err != nil {
		return err
	}
	defer file.Close()

	found := false
	var domain router.Domain
	err = router.VisitGeoEntries(file, func(entry []byte) error {
		country, err := router.GeoEntryCountry(entry)
		if err != nil || !strings.EqualFold(country, "cn") {
			return err
		}
		found = true
		return router.VisitGeoFields(entry, func(num protowire.Number, b []byte) error {
			if num != 2 {
				return nil
			}
			if err := proto.Unmarshal(b, &domain); err != nil {
				return err
			}
			return validateDomain(&domain)
		})
	})
	if err == nil && !found {
		return fmt.Errorf("country CN not found in %s", name)
	}
	return err
}

func validateDomain(domain *router.Domain) error {
	switch domain.Type {
	case router.Domain_Regex:
		_, err := regexp.Compile(domain.Value)
		return err
	case router.Domain_Domain, router.Domain_Full:
		if SiteMatcherName() == "succinct" {
			pattern := domain.Value
			if domain.Type == router.Domain_Domain {
				pattern = "+." + pattern
			}
			_, err := trie.ValidAndSplitDomain(pattern)
			return err
		}
	case router.Domain_Plain:
		return nil
	default:
		if SiteMatcherName() == "mph" {
			return fmt.Errorf("unsupported domain type %v", domain.Type)
		}
	}
	return nil
}

// VerifyDatabase checks downloaded protobuf data in place before installation.
// Decode one Domain or CIDR at a time instead of retaining every record.
func VerifyDatabase(name string, data []byte) error {
	var record proto.Message
	switch name {
	case C.GeositeName:
		record = new(router.Domain)
	case C.GeoipName:
		record = new(router.CIDR)
	default:
		return fmt.Errorf("unknown geodata database %q", name)
	}
	found := false
	err := router.VisitGeoFields(data, func(num protowire.Number, entry []byte) error {
		if num != 1 {
			return nil
		}
		country, err := router.GeoEntryCountry(entry)
		if err != nil {
			return err
		}
		found = found || strings.EqualFold(country, "cn")
		return router.VisitGeoFields(entry, func(num protowire.Number, b []byte) error {
			if num == 2 {
				return proto.Unmarshal(b, record)
			}
			return nil
		})
	})
	if err == nil && !found {
		return fmt.Errorf("country CN not found in %s", name)
	}
	return err
}
