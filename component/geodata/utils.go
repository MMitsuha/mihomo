package geodata

import (
	"fmt"
	"strings"
	"sync/atomic"

	"github.com/metacubex/mihomo/common/singleflight"
	"github.com/metacubex/mihomo/component/geodata/router"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/constant/features"
	"github.com/metacubex/mihomo/log"
)

var (
	geoMode           bool
	geoLoaderName     = "memconservative"
	geoSiteMatcherMPH atomic.Bool
)

//  geoLoaderName = "standard"

func GeodataMode() bool {
	return geoMode
}

func LoaderName() string {
	return geoLoaderName
}

func SiteMatcherName() string {
	if geoSiteMatcherMPH.Load() {
		return "mph"
	}
	return "succinct"
}

func SetGeodataMode(newGeodataMode bool) {
	geoMode = newGeodataMode
}

func SetLoader(newLoader string) {
	if newLoader == "memc" {
		newLoader = "memconservative"
	}
	geoLoaderName = newLoader
}

func SetSiteMatcher(newMatcher string) {
	geoSiteMatcherMPH.Store(newMatcher == "mph" || newMatcher == "hybrid")
}

func Verify(name string) error {
	switch name {
	case C.GeositeName:
		if features.WithLowMemory {
			return verifySiteFile(name)
		}
		_, err := LoadGeoSiteMatcher("CN")
		return err
	case C.GeoipName:
		_, err := LoadGeoIPMatcher("CN")
		return err
	default:
		return fmt.Errorf("not support name")
	}
}

var loadGeoSiteMatcherListSF = singleflight.Group[[]*router.Domain]{StoreResult: !features.WithLowMemory}
var loadGeoSiteMatcherSF = singleflight.Group[router.DomainMatcher]{StoreResult: true}

func LoadGeoSiteMatcher(countryCode string) (router.DomainMatcher, error) {
	return LoadGeoSiteMatcherWithImplementation(countryCode, SiteMatcherName())
}

// LoadGeoSiteMatcherWithImplementation uses the matcher selected when a rule was prepared.
func LoadGeoSiteMatcherWithImplementation(countryCode, implementation string) (router.DomainMatcher, error) {
	return loadGeoSiteMatcher(countryCode, implementation, false)
}

// PrepareGeoSiteMatcher records a rule's dependency during configuration load.
func PrepareGeoSiteMatcher(countryCode string) (router.DomainMatcher, error) {
	return loadGeoSiteMatcher(countryCode, SiteMatcherName(), true)
}

func loadGeoSiteMatcher(countryCode, implementation string, forRule bool) (router.DomainMatcher, error) {
	if countryCode == "" {
		return nil, fmt.Errorf("country code could not be empty")
	}

	not := false
	if countryCode[0] == '!' {
		not = true
		countryCode = countryCode[1:]
		if countryCode == "" {
			return nil, fmt.Errorf("country code could not be empty")
		}
	}
	countryCode = strings.ToLower(countryCode)

	parts := strings.Split(countryCode, "@")
	listName := strings.TrimSpace(parts[0])
	attrVal := parts[1:]
	attrs := parseAttrs(attrVal)

	if listName == "" {
		return nil, fmt.Errorf("empty listname in rule: %s", countryCode)
	}

	matcherName := listName
	if !attrs.IsEmpty() {
		matcherName += "@" + attrs.String()
	}
	cacheKey := implementation + "/" + matcherName
	if forRule {
		loadGeoSiteMatcherSF.Keep(cacheKey)
		if !features.WithLowMemory {
			loadGeoSiteMatcherListSF.Keep(listName)
		}
	}
	matcher, err, shared := loadGeoSiteMatcherSF.Do(cacheKey, func() (router.DomainMatcher, error) {
		log.Infoln("Load GeoSite rule: %s", matcherName)
		if attrs.IsEmpty() && len(parts) > 1 {
			log.Warnln("empty attribute list: %s", countryCode)
		}
		if features.WithLowMemory && implementation == "succinct" {
			impl, err := getGeoDataLoaderImplementation(geoLoaderName)
			if err != nil {
				return nil, err
			}
			if l, ok := impl.(interface {
				VisitGeoSite(string, string, func(*router.Domain) error) error
			}); ok {
				var builder router.SuccinctMatcherBuilder
				err := l.VisitGeoSite(C.GeositeName, listName, func(d *router.Domain) error {
					if attrs.Match(d) {
						return builder.Add(d)
					}
					return nil
				})
				if err != nil {
					return nil, err
				}
				matcher := builder.Build()
				if !attrs.IsEmpty() && matcher.Count() == 0 {
					log.Warnln("attribute match no rule: geosite: %s", countryCode)
				}
				return matcher, nil
			}
		}
		domains, err, shared := loadGeoSiteMatcherListSF.Do(listName, func() ([]*router.Domain, error) {
			geoLoader, err := GetGeoDataLoader(geoLoaderName)
			if err != nil {
				return nil, err
			}
			return geoLoader.LoadGeoSite(listName)
		})
		if err != nil {
			if !shared {
				loadGeoSiteMatcherListSF.Forget(listName) // don't store the error result
			}
			return nil, err
		}

		if !attrs.IsEmpty() {
			filteredDomains := make([]*router.Domain, 0, len(domains))
			hasAttrMatched := false
			for _, domain := range domains {
				if attrs.Match(domain) {
					hasAttrMatched = true
					filteredDomains = append(filteredDomains, domain)
				}
			}
			if !hasAttrMatched {
				log.Warnln("attribute match no rule: geosite: %s", countryCode)
			}
			domains = filteredDomains
		}

		/**
		linear: linear algorithm
		matcher, err := router.NewDomainMatcher(domains)
		mph：minimal perfect hash algorithm
		*/
		if implementation == "mph" {
			return router.NewMphMatcherGroup(domains)
		} else {
			return router.NewSuccinctMatcherGroup(domains)
		}
	})
	if err != nil {
		if !shared {
			loadGeoSiteMatcherSF.Forget(cacheKey) // don't store the error result
		}
		return nil, err
	}
	if not {
		matcher = router.NewNotDomainMatcherGroup(matcher)
	}

	return matcher, nil
}

var loadGeoIPMatcherSF = singleflight.Group[router.IPMatcher]{StoreResult: true}

func LoadGeoIPMatcher(country string) (router.IPMatcher, error) {
	return loadGeoIPMatcher(country, false)
}

// PrepareGeoIPMatcher records a rule's dependency during configuration load.
func PrepareGeoIPMatcher(country string) (router.IPMatcher, error) {
	return loadGeoIPMatcher(country, true)
}

func loadGeoIPMatcher(country string, forRule bool) (router.IPMatcher, error) {
	if len(country) == 0 {
		return nil, fmt.Errorf("country code could not be empty")
	}

	not := false
	if country[0] == '!' {
		not = true
		country = country[1:]
	}
	country = strings.ToLower(country)
	if forRule {
		loadGeoIPMatcherSF.Keep(country)
	}

	matcher, err, shared := loadGeoIPMatcherSF.Do(country, func() (router.IPMatcher, error) {
		log.Infoln("Load GeoIP rule: %s", country)
		geoLoader, err := GetGeoDataLoader(geoLoaderName)
		if err != nil {
			return nil, err
		}
		cidrList, err := geoLoader.LoadGeoIP(country)
		if err != nil {
			return nil, err
		}
		return router.NewGeoIPMatcher(cidrList)
	})
	if err != nil {
		if !shared {
			loadGeoIPMatcherSF.Forget(country) // don't store the error result
			log.Warnln("Load GeoIP rule: %s", country)
		}
		return nil, err
	}
	if not {
		matcher = router.NewNotIpMatcherGroup(matcher)
	}
	return matcher, nil
}

func ClearGeoSiteCache() {
	loadGeoSiteMatcherListSF.Reset()
	loadGeoSiteMatcherSF.Reset()
}

// BeginMatcherUpdate keeps shared matchers available while new rules are
// constructed. Commit after providers finish loading, or roll back on error.
// Configuration loads must be serialized by the caller.
func BeginMatcherUpdate() func(commit bool) {
	finishSite := loadGeoSiteMatcherSF.BeginCacheUpdate()
	finishIP := loadGeoIPMatcherSF.BeginCacheUpdate()
	finishLists := loadGeoSiteMatcherListSF.BeginCacheUpdate()
	return func(commit bool) {
		finishSite(commit)
		finishIP(commit)
		finishLists(commit)
	}
}

func ClearGeoIPCache() {
	loadGeoIPMatcherSF.Reset()
}
