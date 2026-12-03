package outboundgroup

import (
	"errors"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/memorypressure"
	C "github.com/metacubex/mihomo/constant"
)

func TestMemoryPressureSkipsFailureTriggeredCheck(t *testing.T) {
	memorypressure.SetLevel(1)
	defer memorypressure.SetLevel(0)

	gb := NewGroupBase(GroupBaseOption{})
	checked := make(chan struct{}, 2)
	check := func() { checked <- struct{}{} }
	err := errors.New("connection refused")
	gb.onDialFailed(C.Shadowsocks, err, check)
	select {
	case <-checked:
		t.Fatal("dial failure started a check under pressure")
	case <-time.After(50 * time.Millisecond):
	}

	memorypressure.SetLevel(0)
	gb.onDialFailed(C.Shadowsocks, err, check)
	select {
	case <-checked:
	case <-time.After(time.Second):
		t.Fatal("dial failure did not start a check after recovery")
	}
}
