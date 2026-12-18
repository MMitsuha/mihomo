package provider

import (
	"testing"

	"github.com/dlclark/regexp2"
)

func TestIndependentHealthCheckFilters(t *testing.T) {
	opt := &extraOption{filters: make(map[string]*regexp2.Regexp)}
	if !opt.matches("other") {
		t.Fatal("empty filter excluded a proxy")
	}
	splitAndAddFiltersToExtra(`local\ `, opt)
	if opt.matches("other") {
		t.Fatal("invalid filter became a wildcard")
	}
	splitAndAddFiltersToExtra("(?i)^here$` ^there$ ", opt)
	splitAndAddFiltersToExtra(`^(ab)\1$`, opt)
	if !opt.matches("HERE") || !opt.matches("there") || !opt.matches("abab") || opt.matches("THERE") {
		t.Fatal("shared health check changed the semantics of a filter")
	}
}
