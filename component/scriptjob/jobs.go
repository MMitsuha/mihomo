// Package scriptjob runs a profile's scheduled and manually triggered scripts.
package scriptjob

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/rewrite"
	"github.com/robfig/cron/v3"
)

type RawDefinition struct {
	Name         string   `yaml:"name" json:"name"`
	Script       string   `yaml:"script" json:"script"`
	Cron         string   `yaml:"cron" json:"cron"`
	Enabled      *bool    `yaml:"enabled" json:"enabled"`
	NetworkHosts []string `yaml:"network-hosts" json:"network-hosts"`
}

type Info struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Cron string `json:"cron,omitempty"`
}

type Definition struct {
	Info
	source       string
	networkHosts []string
	schedule     cron.Schedule
}

var parser = cron.NewParser(cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow)

func Parse(raw []RawDefinition) ([]Definition, error) {
	var defs []Definition
	seen := make(map[string]bool)
	for i, row := range raw {
		if row.Enabled != nil && !*row.Enabled {
			continue
		}
		name := strings.TrimSpace(row.Name)
		if name == "" || seen[name] {
			return nil, fmt.Errorf("mitm.jobs[%d].name: expected a unique nonempty name", i)
		}
		seen[name] = true
		expr := strings.TrimSpace(row.Cron)
		var schedule cron.Schedule
		if expr != "" {
			if len(strings.Fields(expr)) != 5 || strings.Contains(expr, "=") {
				return nil, fmt.Errorf("mitm.jobs[%d].cron: expected five cron fields", i)
			}
			var err error
			schedule, err = parser.Parse(expr)
			if err != nil {
				return nil, fmt.Errorf("mitm.jobs[%d].cron: %w", i, err)
			}
		}
		if err := rewrite.ValidateTaskScript(row.Script); err != nil {
			return nil, fmt.Errorf("mitm.jobs[%d].script: %w", i, err)
		}
		if err := rewrite.ValidateScriptNetworkHosts(row.NetworkHosts); err != nil {
			return nil, fmt.Errorf("mitm.jobs[%d].network-hosts: %w", i, err)
		}
		defs = append(defs, Definition{
			Info: Info{Name: name, Cron: expr}, source: row.Script,
			networkHosts: slices.Clone(row.NetworkHosts), schedule: schedule,
		})
	}
	return defs, nil
}

type job struct {
	definition Definition
	ctx        context.Context
	mu         sync.Mutex
}

func (j *job) run(caller context.Context, trigger, input string) (string, error) {
	if !j.mu.TryLock() {
		return "", errors.New("script job is already running")
	}
	defer j.mu.Unlock()
	if err := j.ctx.Err(); err != nil {
		return "", err
	}
	ctx, cancel := context.WithCancel(caller)
	defer cancel()
	stop := context.AfterFunc(j.ctx, cancel)
	defer stop()
	return rewrite.RunScriptTask(ctx, j.definition.source, trigger, input, j.definition.networkHosts)
}

// Run is the cron.Job callback. Avoid recording script input or results in logs.
func (j *job) Run() {
	if _, err := j.run(j.ctx, "cron", ""); err != nil && j.ctx.Err() == nil {
		log.Warnln("[MITM] cron job %q: %v", j.definition.Name, err)
	}
}

// Registry owns the jobs for one active configuration. The zero value is ready to use.
type Registry struct {
	mu       sync.RWMutex
	cancel   context.CancelFunc
	clock    *cron.Cron
	location *time.Location
	jobs     map[string]*job
	list     []Info
}

var Active Registry

var ErrUnavailable = errors.New("script job is unavailable")

// Replace cancels and drains in-flight tasks before publishing the new profile.
// Passing an empty list stops the clock and removes all manual entry points.
func (r *Registry) Replace(defs []Definition) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cancel != nil {
		r.cancel()
		if r.clock != nil {
			<-r.clock.Stop().Done()
		}
		// A manual invocation may already have looked up the old job.
		// Any later attempt to acquire its mutex observes cancellation.
		for _, j := range r.jobs {
			j.mu.Lock()
			j.mu.Unlock()
		}
		r.clock, r.cancel, r.jobs, r.list = nil, nil, nil, nil
	}
	if len(defs) == 0 {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	r.jobs = make(map[string]*job, len(defs))
	for _, def := range defs {
		def.ID = rand.Text()
		j := &job{definition: def, ctx: ctx}
		r.list = append(r.list, def.Info)
		r.jobs[def.Name] = j
	}
	r.startClock()
}

// SetLocation reschedules future runs when the system time zone changes.
func (r *Registry) SetLocation(zone *time.Location) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.location = zone
	if r.clock != nil {
		r.clock.Stop()
		r.clock = nil
		r.startClock()
	}
}

func (r *Registry) startClock() {
	zone := r.location
	if zone == nil {
		zone = time.Local
	}
	for _, j := range r.jobs {
		if j.definition.schedule == nil {
			continue
		}
		if r.clock == nil {
			r.clock = cron.New(cron.WithLocation(zone))
		}
		r.clock.Schedule(j.definition.schedule, j)
	}
	if r.clock != nil {
		r.clock.Start()
	}
}

func (r *Registry) List() []Info {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]Info{}, r.list...)
}

func (r *Registry) Run(ctx context.Context, name, id, input string) (string, error) {
	r.mu.RLock()
	j := r.jobs[name]
	r.mu.RUnlock()
	if j == nil || j.definition.ID != id {
		return "", ErrUnavailable
	}
	return j.run(ctx, "manual", input)
}
