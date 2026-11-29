package memconservative

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/metacubex/mihomo/component/geodata/router"
	C "github.com/metacubex/mihomo/constant"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

var errListVisited = errors.New("finished visiting requested geodata list")

// VisitGeoSite decodes a single Domain at a time from the selected list.
// The callback must consume the record before returning.
func (m *memConservativeLoader) VisitGeoSite(file, list string, visit func(*router.Domain) error) error {
	var domain router.Domain
	return visitGeoList(file, list, func(entry []byte) error {
		return router.VisitGeoFields(entry, func(num protowire.Number, b []byte) error {
			if num != 2 {
				return nil
			}
			if err := proto.Unmarshal(b, &domain); err != nil {
				return err
			}
			return visit(&domain)
		})
	})
}

func visitGeoList(file, list string, visit func([]byte) error) error {
	f, err := os.Open(C.Path.GetAssetLocation(file))
	if err != nil {
		return err
	}
	defer f.Close()
	err = router.VisitGeoEntries(f, func(entry []byte) error {
		country, err := router.GeoEntryCountry(entry)
		if err != nil || !strings.EqualFold(country, list) {
			return err
		}
		err = visit(entry)
		if err != nil {
			return err
		}
		return errListVisited
	})
	switch err {
	case errListVisited:
		return nil
	case nil:
		return fmt.Errorf("list %s not found in %s", list, file)
	default:
		return err
	}
}
