// Package scriptjob runs a profile's scheduled and manually triggered scripts.
package scriptjob

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/rewrite"
	"github.com/robfig/cron/v3"
)

type RawDefinition struct {
	ModuleID       string   `yaml:"-" json:"-"`
	RawName        string   `yaml:"-" json:"-"`
	Kind           string   `yaml:"kind" json:"kind"`
	Event          string   `yaml:"event" json:"event"`
	Name           string   `yaml:"name" json:"name"`
	Script         string   `yaml:"script" json:"script"`
	ScriptArgument *string  `yaml:"script-argument,omitempty" json:"script-argument,omitempty"`
	Cron           string   `yaml:"cron" json:"cron"`
	Enabled        *bool    `yaml:"enabled" json:"enabled"`
	NetworkHosts   []string `yaml:"network-hosts" json:"network-hosts"`
}

type Info struct {
	ModuleID string `json:"moduleID,omitempty"`
	RawName  string `json:"rawName,omitempty"`
	Kind     string `json:"kind,omitempty"`
	ID       string `json:"id"`
	Name     string `json:"name"`
	Cron     string `json:"cron,omitempty"`
}

type Definition struct {
	Info
	event    string
	program  *rewrite.TaskProgram
	schedule cron.Schedule
}

func Parse(raw []RawDefinition) ([]Definition, error) {
	return ParseWithCache(raw, make(rewrite.ScriptCache))
}

func ParseWithCache(raw []RawDefinition, cache rewrite.ScriptCache) ([]Definition, error) {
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
		kind := row.Kind
		event := row.Event
		if row.ModuleID == "" {
			kind, event = "", ""
		} else {
			switch kind {
			case "":
				kind = "manual"
				if expr != "" {
					kind = "cron"
				}
			case "network-changed":
				event = "network-changed"
			case "event":
				if event == "engine-started" {
					event = "start"
				}
				if event != "network-changed" && event != "network-change" && event != "start" && event != "wake" && event != "profile-reloaded" && event != "notification" {
					return nil, fmt.Errorf("mitm.jobs[%d]: unsupported event", i)
				}
				if event == "network-change" {
					event = "network-changed"
				}
			case "manual", "panel", "generic", "cron":
			default:
				return nil, fmt.Errorf("mitm.jobs[%d]: unsupported kind", i)
			}
			if (kind == "cron") != (expr != "") || (event != "" && kind != "event" && kind != "network-changed") {
				return nil, fmt.Errorf("mitm.jobs[%d]: conflicting job triggers", i)
			}
		}
		var schedule cron.Schedule
		if expr != "" {
			var err error
			schedule, err = ParseSchedule(expr)
			if err != nil {
				return nil, fmt.Errorf("mitm.jobs[%d].cron: %w", i, err)
			}
		}
		if err := rewrite.ValidateScriptNetworkHosts(row.NetworkHosts); err != nil {
			return nil, fmt.Errorf("mitm.jobs[%d].network-hosts: %w", i, err)
		}
		program, err := cache.CompileTask(row.Script, row.ModuleID, row.ScriptArgument, row.NetworkHosts)
		if err != nil {
			return nil, fmt.Errorf("mitm.jobs[%d].script: %w", i, err)
		}
		defs = append(defs, Definition{
			Info: Info{Name: name, Cron: expr, Kind: kind, RawName: row.RawName, ModuleID: row.ModuleID}, program: program, event: event, schedule: schedule,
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
	return j.definition.program.Run(ctx, trigger, input)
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
	trigger := "manual"
	if j.definition.Kind == "panel" || j.definition.Kind == "generic" {
		trigger = j.definition.Kind
	}
	return j.run(ctx, trigger, input)
}

// RunNotification isolates the tapped notification from unrelated modules.
// The caller supplies the owner from the trusted notification record, not JS.
func (r *Registry) RunNotification(ctx context.Context, moduleID, input string) error {
	if moduleID == "" {
		return ErrUnavailable
	}
	var tap struct {
		Event string `json:"event"`
	}
	if len(input) > 64<<10 || json.Unmarshal([]byte(input), &tap) != nil || tap.Event != "notification" {
		return errors.New("invalid notification event")
	}
	jobs := r.eventJobs("notification", moduleID)
	if len(jobs) == 0 {
		return ErrUnavailable
	}
	var result error
	for _, j := range jobs {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := j.run(ctx, "event", input); err != nil {
			result = errors.Join(result, err)
		}
	}
	return result
}

func (r *Registry) eventJobs(event, moduleID string) []*job {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var jobs []*job
	for _, info := range r.list {
		if j := r.jobs[info.Name]; j.definition.event == event && (moduleID == "" || info.ModuleID == moduleID) {
			jobs = append(jobs, j)
		}
	}
	return jobs
}

// Dispatch takes a snapshot under the registry lock and leaves execution on
// a worker. The existing job cancellation fence prevents stale invocations.
func (r *Registry) Dispatch(event string) {
	switch event {
	case "network-changed", "start", "wake", "profile-reloaded":
	default:
		return
	}
	jobs := r.eventJobs(event, "")
	if len(jobs) == 0 {
		return
	}
	go func() {
		for _, j := range jobs {
			if j.ctx.Err() != nil {
				return
			}
			if _, err := j.run(j.ctx, j.definition.Kind, `{"event":"`+event+`"}`); err != nil && j.ctx.Err() == nil {
				log.Warnln("[MITM] event job %q: %v", j.definition.Name, err)
			}
		}
	}()
}
