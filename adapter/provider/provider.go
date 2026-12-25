package provider

import (
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/common/convert"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/common/yaml"
	"github.com/metacubex/mihomo/component/age"
	"github.com/metacubex/mihomo/component/profile/cachefile"
	"github.com/metacubex/mihomo/component/resource"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/tunnel/statistic"

	"github.com/dlclark/regexp2"
	"github.com/metacubex/http"
)

const (
	ReservedName = "default"
)

type ProxySchema struct {
	Proxies []map[string]any `yaml:"proxies"`
}

type providerForApi struct {
	Name             string            `json:"name"`
	Type             string            `json:"type"`
	VehicleType      string            `json:"vehicleType"`
	Proxies          []C.Proxy         `json:"proxies"`
	TestUrl          string            `json:"testUrl"`
	ExpectedStatus   string            `json:"expectedStatus"`
	UpdatedAt        time.Time         `json:"updatedAt,omitempty"`
	SubscriptionInfo *SubscriptionInfo `json:"subscriptionInfo,omitempty"`
}

type baseProvider struct {
	mutex       sync.RWMutex
	name        string
	proxies     []C.Proxy
	healthCheck *HealthCheck
	version     uint32
	initialOnce sync.Once
}

func (bp *baseProvider) Name() string {
	return bp.name
}

func (bp *baseProvider) Version() uint32 {
	bp.mutex.RLock()
	defer bp.mutex.RUnlock()
	return bp.version
}

func (bp *baseProvider) Initial() error {
	bp.initialOnce.Do(func() {
		if bp.healthCheck.auto() {
			bp.healthCheck.markInitialPending()
			go bp.healthCheck.process()
		}
	})
	return nil
}

func (bp *baseProvider) HealthCheck() {
	bp.healthCheck.check(false)
}

func (bp *baseProvider) BackgroundHealthCheck() {
	bp.healthCheck.check(true)
}

func (bp *baseProvider) Type() P.ProviderType {
	return P.Proxy
}

func (bp *baseProvider) Proxies() []C.Proxy {
	bp.mutex.RLock()
	defer bp.mutex.RUnlock()
	return bp.proxies
}

func (bp *baseProvider) Count() int {
	bp.mutex.RLock()
	defer bp.mutex.RUnlock()
	return len(bp.proxies)
}

func (bp *baseProvider) Touch() {
	bp.healthCheck.touch()
}

func (bp *baseProvider) HealthCheckURL() string {
	return bp.healthCheck.url
}

func (bp *baseProvider) RegisterHealthCheckTask(url string, expectedStatus utils.IntRanges[uint16], filter string, interval uint) {
	bp.healthCheck.registerHealthCheckTask(url, expectedStatus, filter, interval)
}

func (bp *baseProvider) setProxies(proxies []C.Proxy) {
	bp.mutex.Lock()
	defer bp.mutex.Unlock()
	bp.proxies = proxies
	bp.version += 1
	bp.healthCheck.setProxies(proxies)
	if bp.healthCheck.auto() && !bp.healthCheck.isInitialPending() {
		bp.healthCheck.startBackgroundCheck()
	}
}

func (bp *baseProvider) Close() error {
	bp.healthCheck.close()
	return nil
}

// ProxySetProvider for auto gc
type ProxySetProvider struct {
	*proxySetProvider
}

type proxySetProvider struct {
	baseProvider
	*resource.Fetcher[[]C.Proxy]
	subscriptionInfo atomic.Pointer[SubscriptionInfo]

	lateLoadMu sync.Mutex
	hasFetched bool
	onLateLoad func()
}

func (pp *proxySetProvider) MarshalJSON() ([]byte, error) {
	return json.Marshal(providerForApi{
		Name:             pp.Name(),
		Type:             pp.Type().String(),
		VehicleType:      pp.VehicleType().String(),
		Proxies:          pp.Proxies(),
		TestUrl:          pp.healthCheck.url,
		ExpectedStatus:   pp.healthCheck.expectedStatus.String(),
		UpdatedAt:        pp.UpdatedAt(),
		SubscriptionInfo: pp.subscriptionInfo.Load(),
	})
}

func (pp *proxySetProvider) Name() string {
	return pp.Fetcher.Name()
}

func (pp *proxySetProvider) Update() error {
	_, _, err := pp.Fetcher.Update()
	return err
}

func (pp *proxySetProvider) Initial() error {
	loaded, err := pp.InitialLocal()
	if err != nil || loaded {
		return err
	}
	return pp.InitialRemote()
}

func (pp *proxySetProvider) InitialLocal() (bool, error) {
	if err := pp.baseProvider.Initial(); err != nil {
		return false, err
	}
	_, loaded, err := pp.Fetcher.InitialLocal()
	if err != nil {
		return false, err
	}
	if !loaded {
		return false, nil
	}
	pp.finishInitialLoad()
	return true, nil
}

func (pp *proxySetProvider) InitialRemote() error {
	_, err := pp.Fetcher.InitialRemote()
	if err != nil {
		return err
	}
	pp.finishInitialLoad()
	return nil
}

func (pp *proxySetProvider) finishInitialLoad() {
	if pp.subscriptionInfo.Load() == nil {
		if subscriptionInfo := cachefile.Cache().GetSubscriptionInfo(pp.Name()); subscriptionInfo != "" {
			pp.subscriptionInfo.Store(NewSubscriptionInfo(subscriptionInfo))
		}
	}
	pp.closeAllConnections()
}

func (pp *proxySetProvider) onProxiesFetched(proxies []C.Proxy) {
	pp.setProxies(proxies)
	pp.lateLoadMu.Lock()
	pp.hasFetched = true
	fn := pp.onLateLoad
	pp.onLateLoad = nil
	pp.lateLoadMu.Unlock()
	if fn != nil {
		go fn()
	}
}

// SetOnFirstLoad registers a one-shot callback invoked when proxies arrive
// from a background fetch/retry. If proxies have already been fetched, fn is
// invoked asynchronously immediately.
func (pp *proxySetProvider) SetOnFirstLoad(fn func()) {
	pp.lateLoadMu.Lock()
	if pp.hasFetched {
		pp.lateLoadMu.Unlock()
		if fn != nil {
			go fn()
		}
		return
	}
	pp.onLateLoad = fn
	pp.lateLoadMu.Unlock()
}

func (pp *proxySetProvider) closeAllConnections() {
	statistic.DefaultManager.Range(func(c statistic.Tracker) bool {
		for _, chain := range c.ProviderChains() {
			if chain == pp.Name() {
				_ = c.Close()
				break
			}
		}
		return true
	})
}

func (pp *proxySetProvider) Close() error {
	_ = pp.baseProvider.Close()
	return pp.Fetcher.Close()
}

func NewProxySetProvider(name string, interval time.Duration, payload []map[string]any, parser resource.Parser[[]C.Proxy], vehicle P.Vehicle, hc *HealthCheck) (*ProxySetProvider, error) {
	return newProxySetProvider(name, interval, payload, serializedPayloadParser(parser), parser, vehicle, hc)
}

func newProxySetProvider(name string, interval time.Duration, payload []map[string]any, parsePayload proxyPayloadParser, parser resource.Parser[[]C.Proxy], vehicle P.Vehicle, hc *HealthCheck) (*ProxySetProvider, error) {
	pd := &proxySetProvider{
		baseProvider: baseProvider{
			name:        name,
			proxies:     []C.Proxy{},
			healthCheck: hc,
		},
	}
	if len(payload) > 0 {
		proxies, err := parsePayload(payload)
		if err != nil {
			return nil, err
		}
		pd.proxies = proxies
		// Initial starts health checks once the entire configuration is ready.
		hc.setProxies(proxies)
	}

	fetcher := resource.NewFetcher[[]C.Proxy](name, interval, vehicle, nil, parser, pd.onProxiesFetched)
	pd.Fetcher = fetcher
	if httpVehicle, ok := vehicle.(*resource.HTTPVehicle); ok {
		httpVehicle.SetInRead(func(resp *http.Response) {
			if subscriptionInfo := resp.Header.Get("subscription-userinfo"); subscriptionInfo != "" {
				cachefile.Cache().SetSubscriptionInfo(name, subscriptionInfo)
				pd.subscriptionInfo.Store(NewSubscriptionInfo(subscriptionInfo))
			}
		})
	}

	wrapper := &ProxySetProvider{pd}
	runtime.SetFinalizer(wrapper, (*ProxySetProvider).Close)
	return wrapper, nil
}

func (pp *ProxySetProvider) Close() error {
	runtime.SetFinalizer(pp, nil)
	return pp.proxySetProvider.Close()
}

// InlineProvider for auto gc
type InlineProvider struct {
	*inlineProvider
}

type inlineProvider struct {
	baseProvider
	updateAt time.Time
}

func (ip *inlineProvider) MarshalJSON() ([]byte, error) {
	return json.Marshal(providerForApi{
		Name:           ip.Name(),
		Type:           ip.Type().String(),
		VehicleType:    ip.VehicleType().String(),
		Proxies:        ip.Proxies(),
		TestUrl:        ip.healthCheck.url,
		ExpectedStatus: ip.healthCheck.expectedStatus.String(),
		UpdatedAt:      ip.updateAt,
	})
}

func (ip *inlineProvider) VehicleType() P.VehicleType {
	return P.Inline
}

func (ip *inlineProvider) Update() error {
	// make api update happy
	ip.updateAt = time.Now()
	return nil
}

func NewInlineProvider(name string, payload []map[string]any, parser resource.Parser[[]C.Proxy], hc *HealthCheck) (*InlineProvider, error) {
	return newInlineProvider(name, payload, serializedPayloadParser(parser), hc)
}

func newInlineProvider(name string, payload []map[string]any, parsePayload proxyPayloadParser, hc *HealthCheck) (*InlineProvider, error) {
	proxies, err := parsePayload(payload)
	if err != nil {
		return nil, err
	}
	// direct call setProxies on hc to avoid starting a health check process immediately, it should be done by Initial()
	hc.setProxies(proxies)

	ip := &inlineProvider{
		baseProvider: baseProvider{
			name:        name,
			proxies:     proxies,
			healthCheck: hc,
		},
		updateAt: time.Now(),
	}
	wrapper := &InlineProvider{ip}
	runtime.SetFinalizer(wrapper, (*InlineProvider).Close)
	return wrapper, nil
}

func (ip *InlineProvider) Close() error {
	runtime.SetFinalizer(ip, nil)
	return ip.baseProvider.Close()
}

// CompatibleProvider for auto gc
type CompatibleProvider struct {
	*compatibleProvider
}

type compatibleProvider struct {
	baseProvider
}

func (cp *compatibleProvider) MarshalJSON() ([]byte, error) {
	return json.Marshal(providerForApi{
		Name:           cp.Name(),
		Type:           cp.Type().String(),
		VehicleType:    cp.VehicleType().String(),
		Proxies:        cp.Proxies(),
		TestUrl:        cp.healthCheck.url,
		ExpectedStatus: cp.healthCheck.expectedStatus.String(),
	})
}

func (cp *compatibleProvider) Update() error {
	return nil
}

func (cp *compatibleProvider) VehicleType() P.VehicleType {
	return P.Compatible
}

func NewCompatibleProvider(name string, proxies []C.Proxy, hc *HealthCheck) (*CompatibleProvider, error) {
	if len(proxies) == 0 {
		return nil, errors.New("provider need one proxy at least")
	}

	pd := &compatibleProvider{
		baseProvider: baseProvider{
			name:        name,
			proxies:     proxies,
			healthCheck: hc,
		},
	}

	wrapper := &CompatibleProvider{pd}
	runtime.SetFinalizer(wrapper, (*CompatibleProvider).Close)
	return wrapper, nil
}

func (cp *CompatibleProvider) Close() error {
	runtime.SetFinalizer(cp, nil)
	return cp.compatibleProvider.Close()
}

type proxyPayloadParser func([]map[string]any) ([]C.Proxy, error)

// Adapt callers that supply their own byte parser to the provider constructors.
func serializedPayloadParser(parser resource.Parser[[]C.Proxy]) proxyPayloadParser {
	return func(payload []map[string]any) ([]C.Proxy, error) {
		buf, err := yaml.Marshal(ProxySchema{Proxies: payload})
		if err != nil {
			return nil, err
		}
		return parser(buf)
	}
}

type proxiesParser struct {
	ageSecretKey  string
	parseMappings proxyPayloadParser
}

func NewProxiesParser(pdName string, tunnel C.Tunnel, filter string, excludeFilter string, excludeType string, dialerProxy string, override overrideSchema, ageSecretKey string) (resource.Parser[[]C.Proxy], error) {
	p, err := newProxiesParser(pdName, tunnel, filter, excludeFilter, excludeType, dialerProxy, override, ageSecretKey)
	if err != nil {
		return nil, err
	}
	return p.parseBytes, nil
}

func newProxiesParser(pdName string, tunnel C.Tunnel, filter string, excludeFilter string, excludeType string, dialerProxy string, override overrideSchema, ageSecretKey string) (*proxiesParser, error) {
	var excludeTypeArray []string
	if excludeType != "" {
		excludeTypeArray = strings.Split(excludeType, "|")
	}

	var excludeFilterRegs []*regexp2.Regexp
	if excludeFilter != "" {
		for _, excludeFilter := range strings.Split(excludeFilter, "`") {
			excludeFilterReg, err := regexp2.Compile(excludeFilter, regexp2.None)
			if err != nil {
				return nil, fmt.Errorf("invalid excludeFilter regex: %w", err)
			}
			excludeFilterRegs = append(excludeFilterRegs, excludeFilterReg)
		}
	}

	var filterRegs []*regexp2.Regexp
	for _, filter := range strings.Split(filter, "`") {
		filterReg, err := regexp2.Compile(filter, regexp2.None)
		if err != nil {
			return nil, fmt.Errorf("invalid filter regex: %w", err)
		}
		filterRegs = append(filterRegs, filterReg)
	}

	if ageSecretKey != "" {
		if err := age.VeritySecretKeys(ageSecretKey); err != nil {
			return nil, fmt.Errorf("invalid age-secret-key: %w", err)
		}
	}

	p := &proxiesParser{ageSecretKey: ageSecretKey}
	p.parseMappings = func(mappings []map[string]any) ([]C.Proxy, error) {
		proxies := []C.Proxy{}
		proxiesSet := map[string]struct{}{}
		for _, filterReg := range filterRegs {
		LOOP1:
			for idx, mapping := range mappings {
				if len(excludeTypeArray) > 0 {
					mType, ok := mapping["type"]
					if !ok {
						continue
					}
					pType, ok := mType.(string)
					if !ok {
						continue
					}
					for _, excludeType := range excludeTypeArray {
						if strings.EqualFold(pType, excludeType) {
							continue LOOP1
						}
					}
				}
				mName, ok := mapping["name"]
				if !ok {
					continue
				}
				name, ok := mName.(string)
				if !ok {
					continue
				}
				if len(excludeFilterRegs) > 0 {
					for _, excludeFilterReg := range excludeFilterRegs {
						if mat, _ := excludeFilterReg.MatchString(name); mat {
							continue LOOP1
						}
					}
				}
				if len(filter) > 0 {
					if mat, _ := filterReg.MatchString(name); !mat {
						continue
					}
				}
				if _, ok := proxiesSet[name]; ok {
					continue
				}

				if len(dialerProxy) > 0 {
					mapping["dialer-proxy"] = dialerProxy
				}

				err := override.Apply(mapping)
				if err != nil {
					return nil, fmt.Errorf("proxy %d override error: %w", idx, err)
				}

				proxy, err := adapter.ParseProxy(mapping, adapter.WithTunnelForAPI(tunnel), adapter.WithProviderName(pdName))
				if err != nil {
					return nil, fmt.Errorf("proxy %d error: %w", idx, err)
				}

				proxiesSet[name] = struct{}{}
				proxies = append(proxies, proxy)
			}
		}

		if len(proxies) == 0 {
			if len(filter) > 0 {
				return nil, errors.New("doesn't match any proxy, please check your filter")
			}
			return nil, errors.New("file doesn't have any proxy")
		}

		return proxies, nil
	}
	return p, nil
}

func (p *proxiesParser) parseBytes(buf []byte) ([]C.Proxy, error) {
	schema := &ProxySchema{}

	// decrypt config
	buf, err := age.DecryptBytes(buf, p.ageSecretKey)
	if err != nil {
		return nil, fmt.Errorf("decrypt config error: %w", err)
	}

	if err := yaml.Unmarshal(buf, schema); err != nil {
		proxies, err1 := convert.ConvertsV2Ray(buf)
		if err1 != nil {
			return nil, fmt.Errorf("%w, %w", err, err1)
		}
		schema.Proxies = proxies
	}

	if schema.Proxies == nil {
		return nil, errors.New("file must have a `proxies` field")
	}

	return p.parseMappings(schema.Proxies)
}

// parsePayload owns the shallow node maps copied by structure.Decoder.
// Detach nested maps and slices before overrides can write into them.
func (p *proxiesParser) parsePayload(payload []map[string]any) ([]C.Proxy, error) {
	for _, mapping := range payload {
		for key, value := range mapping {
			if key == "<<" || !plainPayloadValue(value) {
				// Programmatic callers may supply typed Go values, including YAML
				// marshalers. Preserve their YAML normalization and errors.
				return serializedPayloadParser(p.parseBytes)(payload)
			}
			mapping[key] = cloneOverrideValue(value)
		}
	}
	return p.parseMappings(payload)
}

func plainPayloadValue(value any) bool {
	switch value := value.(type) {
	case nil, string, bool, int:
		return true
	case []any:
		for _, item := range value {
			if !plainPayloadValue(item) {
				return false
			}
		}
	case map[string]any:
		for key, item := range value {
			if key == "<<" || !plainPayloadValue(item) {
				return false
			}
		}
	default:
		return false
	}
	return true
}
