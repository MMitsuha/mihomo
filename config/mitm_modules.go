package config

import (
	"fmt"
	"slices"

	"github.com/metacubex/mihomo/component/scriptjob"
	C "github.com/metacubex/mihomo/constant"
)

type MitmPortScope struct {
	Port             uint16
	Domains, Exclude []string
}

// ApplyMitmModules overlays an ordered set of locally enabled modules on a
// freshly parsed profile. Never take the cross product of domains and ports.
func (cfg *Config) ApplyMitmModules(modules []RawMitm) error {
	if len(modules) == 0 {
		return nil
	}
	group := &C.MitmConfig{Enable: true}
	grants := make(map[string]bool)
	controls := make(map[string]bool)
	add := func(layer *C.MitmConfig) {
		group.Layers = append(group.Layers, layer)
		for _, port := range layer.Ports {
			if !slices.Contains(group.Ports, port) {
				group.Ports = append(group.Ports, port)
			}
		}
	}
	var jobs []scriptjob.Definition
	if cfg.Mitm != nil && cfg.Mitm.Enable {
		jobs = slices.Clone(cfg.ScriptJobs)
	}
	names := make(map[string]bool, len(jobs))
	for _, job := range jobs {
		names[job.Name] = true
	}
	for i, module := range modules {
		if !module.Enable {
			continue
		}
		if module.PolicyModule != "" {
			grants[module.PolicyModule] = true
			if module.AllowControl {
				controls[module.PolicyModule] = true
			}
		}
		if len(module.Rules) > 0 {
			layer, err := parseMitm(module, cfg.RuleProviders)
			if err != nil {
				return fmt.Errorf("module %d: %w", i+1, err)
			}
			if len(layer.DomainMatchers) == 0 || len(layer.Ports) == 0 {
				return fmt.Errorf("module %d: explicit MITM domains and ports required", i+1)
			}
			if module.HTTPOnly {
				layer.HTTPOnly = true
				layer.AutoQUICFallback = false
			}
			add(layer)
			// A single module may declare different hosts for different ports.
			// Share its compiled rewrites but never its per-port domain filters.
			for _, scope := range module.AdditionalScopes {
				other := *layer
				other.Ports = []uint16{scope.Port}
				other.Domain, other.ExcludeDomain = scope.Domains, scope.Exclude
				other.DomainMatchers, err = parseMitmDomain(scope.Domains, "mitm.domain", cfg.RuleProviders)
				if err != nil {
					return err
				}
				if scope.Port == 0 || len(other.DomainMatchers) == 0 {
					return fmt.Errorf("invalid additional scope for module %d", i+1)
				}
				other.ExcludeDomainMatchers, err = parseMitmDomain(scope.Exclude, "mitm.exclude-domain", cfg.RuleProviders)
				if err != nil {
					return err
				}
				add(&other)
			}
		}
		defs, err := scriptjob.Parse(module.Jobs)
		if err != nil {
			return fmt.Errorf("module %d: %w", i+1, err)
		}
		for _, job := range defs {
			base := job.Name
			for suffix := 2; names[job.Name]; suffix++ {
				job.Name = fmt.Sprintf("%s (%d)", base, suffix)
			}
			names[job.Name] = true
			jobs = append(jobs, job)
		}
	}
	if cfg.Mitm != nil && cfg.Mitm.Enable {
		add(cfg.Mitm)
	}
	cfg.Mitm, cfg.ScriptJobs = group, jobs
	cfg.ModulePolicies = grants
	cfg.ModuleControls = controls
	return nil
}
