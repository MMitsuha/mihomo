package log

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
)

type logArgument struct{ formatted bool }

func (a *logArgument) String() string {
	a.formatted = true
	return "message"
}

func TestRecordingLevel(t *testing.T) {
	old := Level()
	defer SetLevel(old)
	defer recordingLevel.Store(nil)
	var stdout bytes.Buffer
	defer logrus.SetOutput(logrus.StandardLogger().Out)
	logrus.SetOutput(&stdout)
	sub := Subscribe()
	defer UnSubscribe(sub)
	expect := func(severity LogLevel, message string) {
		t.Helper()
		select {
		case got := <-sub:
			if got.LogLevel != severity || got.Payload != message {
				t.Fatalf("got %+v, want %s %q", got, severity, message)
			}
		case <-time.After(time.Second):
			t.Fatalf("missing %s %q", severity, message)
		}
	}

	SetLevel(ERROR)
	Debugln("standalone subscriber")
	expect(DEBUG, "standalone subscriber")
	if stdout.Len() != 0 {
		t.Fatalf("standalone debug event reached stdout at error level: %s", &stdout)
	}

	SetRecordingLevel(WARNING)
	SetLevel(DEBUG)
	if got := Level(); got != WARNING {
		t.Fatalf("level after configuration update = %s, want warning", got)
	}
	arg := &logArgument{}
	Infoln("%s", arg)
	SingLogger.Info(arg)
	Warnln("warning subscriber")
	expect(WARNING, "warning subscriber")
	if arg.formatted {
		t.Fatal("formatted an event below the recording level")
	}

	SetRecordingLevel(SILENT)
	Errorln("suppressed")
	SetRecordingLevel(DEBUG)
	SingLogger.Debug("100% verbose")
	expect(DEBUG, "100% verbose")
	if output := stdout.String(); !strings.Contains(output, "warning subscriber") ||
		!strings.Contains(output, "100% verbose") || strings.Contains(output, "suppressed") {
		t.Fatalf("unexpected log output: %s", output)
	}
}
