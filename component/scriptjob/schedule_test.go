package scriptjob

import (
	"testing"
	"time"
)

func TestCronCalendarSchedules(t *testing.T) {
	for _, tc := range []struct{ expr, from, want string }{
		{"@annually", "2025-05-03T18:00:00Z", "2026-01-01T00:00:00Z"},
		{"@every 15m", "2025-01-01T12:00:00Z", "2025-01-01T12:15:00Z"},
		{"TZ=Asia/Shanghai @daily", "2025-04-01T13:00:00Z", "2025-04-01T16:00:00Z"},
		{"CRON_TZ=America/New_York 30 2 * * *", "2025-03-09T00:00:00Z", "2025-03-10T06:30:00Z"},
		{"15 */15 8-18 ? JAN MON-FRI", "2026-01-02T12:00:20Z", "2026-01-02T12:15:15Z"},
		{"*/15 * * * * *", "2026-01-01T12:00:25Z", "2026-01-01T12:00:30Z"},
		{"0 0 0 ? * 5-7 2038,2043-2048/2", "2038-12-31T23:59:59Z", "2043-01-02T00:00:00Z"},
		{"0 9 * * 7", "2026-01-01T12:00:00Z", "2026-01-04T09:00:00Z"},
		{"0 0 0 L FEB ? 2032", "2026-01-01T00:00:00Z", "2032-02-29T00:00:00Z"},
		{"0 0 0 L-2 * ?", "2026-01-01T00:00:00Z", "2026-01-29T00:00:00Z"},
		{"0 0 0 LW * ?", "2026-01-01T00:00:00Z", "2026-01-30T00:00:00Z"},
		{"0 0 0 1W * ?", "2026-02-01T00:00:00Z", "2026-02-02T00:00:00Z"},
		{"0 0 9 ? * MON#2", "2026-01-01T00:00:00Z", "2026-01-12T09:00:00Z"},
		{"0 0 9 ? * FRIL", "2026-01-01T00:00:00Z", "2026-01-30T09:00:00Z"},
		{"0 0 9 ? * 7L", "2026-01-01T00:00:00Z", "2026-01-25T09:00:00Z"},
	} {
		t.Run(tc.expr, func(t *testing.T) {
			from, err := time.Parse(time.RFC3339, tc.from)
			if err != nil {
				t.Fatal(err)
			}
			s, err := ParseSchedule(tc.expr)
			if err != nil {
				t.Fatal(err)
			}
			if got := s.Next(from).UTC().Format(time.RFC3339); got != tc.want {
				t.Errorf("got %s, want %s", got, tc.want)
			}
		})
	}
}

func TestCronInvalidOrExpired(t *testing.T) {
	for _, expr := range []string{"", "* * * * * *", "0,59 * * * * *", "*/0 * * * * *", "@every 1s", "@never", "TZ=Europe/London", "TZ= 5 9 * * *", "0 9 ? * ? 2050", "? 9 * * *", "0 0 0 ? * 8", "0 0 0 L * MON", "0 0 0 32W * ?", "0 0 0 ? * SUN#6", "0 0 0 * * 3 2111", "0 0 0 * * ? 2025/0", "0 0 0 * * ? 2030-2025", "0 0 0 * * ? 2025-2026 x"} {
		if _, err := ParseSchedule(expr); err == nil {
			t.Errorf("accepted %q", expr)
		}
	}
	s, err := ParseSchedule("0 0 0 * * ? 2020")
	if err != nil || !s.Next(time.Date(2021, 1, 1, 0, 0, 0, 0, time.UTC)).IsZero() {
		t.Fatalf("expired schedule: %v", err)
	}
}
