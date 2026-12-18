package provider

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/atomic"
	"github.com/metacubex/mihomo/common/memorypressure"
	"github.com/metacubex/mihomo/common/singledo"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	"github.com/dlclark/regexp2"
	"golang.org/x/sync/errgroup"
)

// autoLatencyTestEnabled gates the latency checks mihomo starts on its
// own: the background round that runs when a provider or a compatible
// group is initialised, and the periodic ticker rounds that follow. The
// host app flips the flag from its runtime settings on every Start /
// Reload. Manual tests (controller API) and the dial-failure recovery
// check in outboundgroup do not go through these entry points and stay
// unaffected.
var autoLatencyTestEnabled = atomic.NewBool(true)

// SetAutoLatencyTestEnabled turns mihomo-initiated node latency checks on
// or off for the whole process.
func SetAutoLatencyTestEnabled(enabled bool) {
	autoLatencyTestEnabled.Store(enabled)
}

// AutoLatencyTestEnabled reports whether mihomo-initiated node latency
// checks are currently allowed.
func AutoLatencyTestEnabled() bool {
	return autoLatencyTestEnabled.Load()
}

type HealthCheckOption struct {
	URL      string
	Interval uint
}

type extraOption struct {
	expectedStatus utils.IntRanges[uint16]
	filters        map[string]*regexp2.Regexp
}

type HealthCheck struct {
	ctx            context.Context
	ctxCancel      context.CancelFunc
	url            string
	extra          map[string]*extraOption
	mu             sync.Mutex
	proxies        []C.Proxy
	interval       time.Duration
	lazy           bool
	expectedStatus utils.IntRanges[uint16]
	lastTouch      atomic.TypedValue[time.Time]
	singleDo       *singledo.Single[bool]
	timeout        time.Duration
}

func (hc *HealthCheck) startBackgroundCheck() {
	if !autoLatencyTestEnabled.Load() || memorypressure.BackgroundPaused() {
		return
	}
	go hc.check(true)
}

func (hc *HealthCheck) process() {
	ticker := time.NewTicker(hc.interval)
	hc.startBackgroundCheck()
	for {
		select {
		case <-ticker.C:
			if memorypressure.BackgroundPaused() || !autoLatencyTestEnabled.Load() {
				continue
			}
			lastTouch := hc.lastTouch.Load()
			since := time.Since(lastTouch)
			if !hc.lazy || since < hc.interval {
				hc.check(true)
			} else {
				log.Debugln("Skip once health check because we are lazy")
			}
		case <-hc.ctx.Done():
			ticker.Stop()
			return
		}
	}
}

func (hc *HealthCheck) setProxies(proxies []C.Proxy) {
	hc.proxies = proxies
}

func (hc *HealthCheck) registerHealthCheckTask(url string, expectedStatus utils.IntRanges[uint16], filter string, interval uint) {
	url = strings.TrimSpace(url)
	if len(url) == 0 || url == hc.url {
		log.Debugln("ignore invalid health check url: %s", url)
		return
	}

	hc.mu.Lock()
	defer hc.mu.Unlock()

	// if the provider has not set up health checks, then modify it to be the same as the group's interval
	if hc.interval == 0 {
		hc.interval = time.Duration(interval) * time.Second
	}

	if hc.extra == nil {
		hc.extra = make(map[string]*extraOption)
	}

	// prioritize the use of previously registered configurations, especially those from provider
	if _, ok := hc.extra[url]; ok {
		// provider default health check does not set filter
		if url != hc.url && len(filter) != 0 {
			splitAndAddFiltersToExtra(filter, hc.extra[url])
		}

		log.Debugln("health check url: %s exists", url)
		return
	}

	option := &extraOption{filters: map[string]*regexp2.Regexp{}, expectedStatus: expectedStatus}
	splitAndAddFiltersToExtra(filter, option)
	hc.extra[url] = option
}

func splitAndAddFiltersToExtra(filter string, option *extraOption) {
	// Compile independently. Joining different groups' patterns changes
	// capture numbering and can leak inline flags between alternatives.
	for part := range strings.SplitSeq(filter, "`") {
		pattern := strings.TrimSpace(part)
		if pattern == "" {
			continue
		}
		if _, ok := option.filters[pattern]; ok {
			continue
		}
		re, err := regexp2.Compile(pattern, regexp2.None)
		if err != nil {
			log.Warnln("[HealthCheck] invalid provider filter: %v", err)
		}
		// Retain a failed pattern as a non-match, not a wildcard.
		option.filters[pattern] = re
	}
}

func (opt *extraOption) matches(name string) bool {
	for _, re := range opt.filters {
		if re != nil {
			if matched, _ := re.MatchString(name); matched {
				return true
			}
		}
	}
	return len(opt.filters) == 0
}

func (hc *HealthCheck) auto() bool {
	return hc.interval != 0
}

func (hc *HealthCheck) touch() {
	hc.lastTouch.Store(time.Now())
}

func (hc *HealthCheck) check(background bool) {
	if len(hc.proxies) == 0 || (background && memorypressure.BackgroundPaused()) {
		return
	}

	run := func() (bool, error) {
		var interrupted atomic.Bool
		skip := func() bool {
			if background && memorypressure.BackgroundPaused() {
				interrupted.Store(true)
				return true
			}
			return false
		}
		id := utils.NewUUIDV4().String()
		log.Debugln("Start New Health Checking {%s}", id)
		b := new(errgroup.Group)
		b.SetLimit(10)

		// execute default health check
		option := &extraOption{filters: nil, expectedStatus: hc.expectedStatus}
		hc.execute(b, hc.url, id, option, skip)

		// execute extra health check
		if len(hc.extra) != 0 {
			for url, option := range hc.extra {
				hc.execute(b, url, id, option, skip)
			}
		}
		_ = b.Wait()
		log.Debugln("Finish A Health Checking {%s}", id)
		if interrupted.Load() {
			// Do not cache an incomplete round. A manual caller waiting for
			// this round retries through the same single-flight gate.
			hc.singleDo.Reset()
			return false, nil
		}
		return true, nil
	}
	for {
		complete, _, _ := hc.singleDo.Do(run)
		if complete || background {
			return
		}
	}
}

func (hc *HealthCheck) execute(b *errgroup.Group, url, uid string, option *extraOption, skip func() bool) {
	url = strings.TrimSpace(url)
	if len(url) == 0 {
		log.Debugln("Health Check has been skipped due to testUrl is empty, {%s}", uid)
		return
	}

	var expectedStatus utils.IntRanges[uint16]
	if option != nil {
		expectedStatus = option.expectedStatus
	}

	for _, proxy := range hc.proxies {
		if skip() {
			return
		}
		// skip proxies that do not require health check
		if option != nil && !option.matches(proxy.Name()) {
			continue
		}

		p := proxy
		b.Go(func() error {
			// Go may have blocked waiting for a slot in the group.
			if skip() {
				return nil
			}
			ctx, cancel := context.WithTimeout(hc.ctx, hc.timeout)
			defer cancel()
			log.Debugln("Health Checking, proxy: %s, url: %s, id: {%s}", p.Name(), url, uid)
			_, _ = p.URLTest(ctx, url, expectedStatus)
			log.Debugln("Health Checked, proxy: %s, url: %s, alive: %t, delay: %d ms uid: {%s}", p.Name(), url, p.AliveForTestUrl(url), p.LastDelayForTestUrl(url), uid)
			return nil
		})
	}
}

func (hc *HealthCheck) close() {
	hc.ctxCancel()
}

func NewHealthCheck(proxies []C.Proxy, url string, timeout uint, interval uint, lazy bool, expectedStatus utils.IntRanges[uint16]) *HealthCheck {
	if url == "" {
		expectedStatus = nil
		interval = 0
	}
	if timeout == 0 {
		timeout = 5000
	}
	ctx, cancel := context.WithCancel(context.Background())

	return &HealthCheck{
		ctx:            ctx,
		ctxCancel:      cancel,
		proxies:        proxies,
		url:            url,
		timeout:        time.Duration(timeout) * time.Millisecond,
		extra:          map[string]*extraOption{},
		interval:       time.Duration(interval) * time.Second,
		lazy:           lazy,
		expectedStatus: expectedStatus,
		singleDo:       singledo.NewSingle[bool](time.Second),
	}
}
