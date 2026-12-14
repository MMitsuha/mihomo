package scriptjob

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/robfig/cron/v3"
)

const minInterval = 10 * time.Second

var (
	parser       = cron.NewParser(cron.SecondOptional | cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow | cron.Descriptor)
	errFrequency = fmt.Errorf("cron interval must be at least %s", minInterval)
	dayName      = map[string]int{"SUN": 0, "MON": 1, "TUE": 2, "WED": 3, "THU": 4, "FRI": 5, "SAT": 6}
	dayRange     = regexp.MustCompile(`^([0-7]|[A-Z]{3}|\*)(?:-([0-7]|[A-Z]{3}))?(?:/([0-9]+))?$`)
	yearRange    = regexp.MustCompile(`^(\*|[0-9]{4})(?:-([0-9]{4}))?(?:/([0-9]+))?$`)
)

// ParseSchedule validates the original expression for both import previews and
// runtime schedules. Leave the clock, time zone and DST arithmetic to robfig.
func ParseSchedule(expression string) (cron.Schedule, error) {
	if len(expression) > 512 {
		return nil, errors.New("cron expression too long")
	}
	words := strings.Fields(expression)
	if len(words) == 0 {
		return nil, errors.New("empty schedule")
	}
	prefix := ""
	if strings.HasPrefix(words[0], "TZ=") || strings.HasPrefix(words[0], "CRON_TZ=") {
		_, name, _ := strings.Cut(words[0], "=")
		if name == "" || len(words) == 1 {
			return nil, errors.New("expected time zone and schedule")
		}
		prefix = words[0] + " "
		words = words[1:]
	}
	if strings.HasPrefix(words[0], "@") {
		words[0] = strings.ToLower(words[0])
		if words[0] == "@every" {
			if len(words) != 2 {
				return nil, errors.New("expected @every duration")
			}
			if d, err := time.ParseDuration(words[1]); err != nil || d < minInterval {
				return nil, errFrequency
			}
		}
		return parser.Parse(prefix + strings.Join(words, " "))
	}
	if len(words) < 5 || len(words) > 7 {
		return nil, errors.New("expected five, six or seven cron fields")
	}
	if len(words) == 5 {
		words = append([]string{"0"}, words...)
	}
	for i, w := range words {
		if strings.Contains(w, "?") && (w != "?" || i != 3 && i != 5) {
			return nil, errors.New("? must stand alone in a day field")
		}
		if strings.HasPrefix(w, ",") || strings.HasSuffix(w, ",") || strings.Contains(w, ",,") {
			return nil, errors.New("empty cron list item")
		}
	}
	var extra calendarSchedule
	if len(words) == 7 {
		if words[6] != "*" {
			years, err := parseYears(words[6])
			if err != nil {
				return nil, err
			}
			extra.years = years
		}
		words = words[:6]
	}
	dom, dow := strings.ToUpper(words[3]), strings.ToUpper(words[5])
	switch {
	case strings.HasPrefix(dom, "L") || strings.HasSuffix(dom, "W"):
		if dow != "*" && dow != "?" {
			return nil, errors.New("special day-of-month requires wildcard weekday")
		}
		day, err := monthDay(dom)
		if err != nil {
			return nil, err
		}
		extra.matches = day
		words[3] = "*"
	case strings.HasSuffix(dow, "L") || strings.Contains(dow, "#"):
		if dom != "*" && dom != "?" {
			return nil, errors.New("special weekday requires wildcard day-of-month")
		}
		name, ordinal, nth := strings.Cut(dow, "#")
		if !nth {
			name = strings.TrimSuffix(name, "L")
		}
		day, ok := dayNumber(name)
		n, err := strconv.Atoi(ordinal)
		if !ok || nth && (err != nil || n < 1 || n > 5) {
			return nil, errors.New("invalid weekday occurrence")
		}
		words[5] = strconv.Itoa(day % 7)
		extra.matches = func(t time.Time) bool {
			if nth {
				return (t.Day()-1)/7+1 == n
			}
			return t.AddDate(0, 0, 7).Month() != t.Month()
		}
	case strings.Contains(dow, "7"):
		normalized, err := normalizeSunday(dow)
		if err != nil {
			return nil, err
		}
		words[5] = normalized
	}
	parsed, err := parser.Parse(prefix + strings.Join(words, " "))
	if err != nil {
		return nil, err
	}
	spec := parsed.(*cron.SpecSchedule)
	// Check across minute boundaries too (e.g. "0,59"). With a sparse
	// minute field those boundaries may be farther than a minute apart.
	last, first := -60, 60
	for i := 0; i < 60; i++ {
		if spec.Second&(1<<i) != 0 {
			if i-last < int(minInterval/time.Second) {
				return nil, errFrequency
			}
			first = min(first, i)
			last = i
		}
	}
	if first+60-last < int(minInterval/time.Second) && (spec.Minute&(spec.Minute>>1) != 0 || spec.Minute&1 != 0 && spec.Minute&(1<<59) != 0) {
		return nil, errFrequency
	}
	if extra.years == nil && extra.matches == nil {
		return spec, nil
	}
	extra.spec = spec
	return &extra, nil
}

func dayNumber(s string) (int, bool) {
	if len(s) == 1 && s[0] >= '0' && s[0] <= '7' {
		return int(s[0] - '0'), true
	}
	d, ok := dayName[s]
	return d, ok
}

// Expand ranges before folding Sunday 7 to 0, so 5-7 stays a valid range.
func normalizeSunday(s string) (string, error) {
	var days []string
	for _, term := range strings.Split(s, ",") {
		p := dayRange.FindStringSubmatch(term)
		if p == nil {
			return "", errors.New("invalid weekday")
		}
		begin, ok := dayNumber(p[1])
		if !ok && p[1] != "*" {
			return "", errors.New("invalid weekday")
		}
		end, step := begin, 1
		if p[2] != "" {
			end, ok = dayNumber(p[2])
			if !ok || end < begin {
				return "", errors.New("invalid weekday range")
			}
		} else if p[3] != "" || p[1] == "*" {
			end = 7
		}
		if p[3] != "" {
			v, err := strconv.Atoi(p[3])
			if err != nil || v < 1 {
				return "", errors.New("invalid weekday step")
			}
			step = min(v, 8)
		}
		for d := begin; d <= end; d += step {
			days = append(days, strconv.Itoa(d%7))
		}
	}
	return strings.Join(days, ","), nil
}

func parseYears(field string) (map[int]bool, error) {
	years := map[int]bool{}
	for _, term := range strings.Split(field, ",") {
		p := yearRange.FindStringSubmatch(term)
		if p == nil {
			return nil, errors.New("invalid year")
		}
		begin, end, step := 1970, 2099, 1
		if p[1] != "*" {
			begin, _ = strconv.Atoi(p[1])
			if p[2] != "" {
				end, _ = strconv.Atoi(p[2])
			} else if p[3] == "" {
				end = begin
			}
		}
		if p[3] != "" {
			v, err := strconv.Atoi(p[3])
			if err != nil || v <= 0 {
				return nil, errors.New("invalid year step")
			}
			step = min(v, 130)
		}
		if begin < 1970 || end > 2099 || begin > end || p[1] == "*" && p[2] != "" {
			return nil, errors.New("expected years 1970 through 2099")
		}
		for year := begin; year <= end; year += step {
			years[year] = true
		}
	}
	return years, nil
}

func monthDay(expr string) (func(time.Time) bool, error) {
	var day, offset int
	var err error
	workday := strings.HasSuffix(expr, "W")
	switch {
	case expr == "L" || expr == "LW":
	case strings.HasPrefix(expr, "L-"):
		offset, err = strconv.Atoi(expr[2:])
		if err != nil || offset < 0 || offset > 30 {
			return nil, errors.New("invalid last day offset")
		}
	default:
		day, err = strconv.Atoi(strings.TrimSuffix(expr, "W"))
		if err != nil || day < 1 || day > 31 {
			return nil, errors.New("invalid nearest weekday")
		}
	}
	return func(t time.Time) bool {
		last := time.Date(t.Year(), t.Month()+1, 0, 12, 0, 0, 0, time.UTC).Day()
		want := day
		if want == 0 {
			want = last - offset
		}
		if want < 1 || want > last {
			return false
		}
		if workday {
			switch time.Date(t.Year(), t.Month(), want, 12, 0, 0, 0, time.UTC).Weekday() {
			case time.Saturday:
				if want == 1 {
					want += 2
				} else {
					want--
				}
			case time.Sunday:
				if want == last {
					want -= 2
				} else {
					want++
				}
			}
		}
		return t.Day() == want
	}, nil
}

type calendarSchedule struct {
	spec    *cron.SpecSchedule
	years   map[int]bool
	matches func(time.Time) bool
}

func (s *calendarSchedule) Next(after time.Time) time.Time {
	zone := s.spec.Location
	if zone == time.Local {
		zone = after.Location()
	}
	cursor := after.In(zone)
	until := cursor.Year() + 41
	if s.years != nil {
		until = 2099
	}
	for cursor.Year() <= until {
		if s.years != nil && !s.years[cursor.Year()] {
			year := cursor.Year() + 1
			for year <= until && !s.years[year] {
				year++
			}
			if year > until {
				return time.Time{}
			}
			cursor = time.Date(year, 1, 1, 0, 0, 0, 0, zone).Add(-time.Second)
		}
		next := s.spec.Next(cursor)
		if next.IsZero() || next.Year() > until {
			return time.Time{}
		}
		if s.years != nil && !s.years[next.Year()] {
			cursor = next
			continue
		}
		if s.matches == nil || s.matches(next) {
			return next.In(after.Location())
		}
		// Skip the rest of this day, not each scheduled second.
		cursor = time.Date(next.Year(), next.Month(), next.Day()+1, 0, 0, 0, 0, zone).Add(-time.Second)
		if !cursor.After(next) {
			cursor = next
		}
	}
	return time.Time{}
}
