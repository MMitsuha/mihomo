package log

import (
	"fmt"
	"os"
	"sync/atomic"

	"github.com/metacubex/mihomo/common/observable"

	log "github.com/sirupsen/logrus"
)

var (
	logCh           = make(chan Event)
	source          = observable.NewObservable[Event](logCh)
	configuredLevel atomic.Int32
	recordingLevel  atomic.Pointer[LogLevel]
)

func init() {
	SetLevel(INFO)
	log.SetOutput(os.Stdout)
	log.SetLevel(log.DebugLevel)
	log.SetFormatter(&log.TextFormatter{
		FullTimestamp:             true,
		TimestampFormat:           "2006-01-02T15:04:05.000000000Z07:00",
		EnvironmentOverrideColors: true,
	})
}

type Event struct {
	LogLevel LogLevel
	Payload  string
}

func (e *Event) Type() string {
	return e.LogLevel.String()
}

func Infoln(format string, v ...any) {
	emit(INFO, format, v...)
}

func Warnln(format string, v ...any) {
	emit(WARNING, format, v...)
}

func Errorln(format string, v ...any) {
	emit(ERROR, format, v...)
}

func Debugln(format string, v ...any) {
	emit(DEBUG, format, v...)
}

func Fatalln(format string, v ...any) {
	log.Fatalf(format, v...)
}

func Subscribe() observable.Subscription[Event] {
	sub, _ := source.Subscribe()
	return sub
}

func UnSubscribe(sub observable.Subscription[Event]) {
	source.UnSubscribe(sub)
}

func Level() LogLevel {
	if minimum := recordingLevel.Load(); minimum != nil {
		return *minimum
	}
	return LogLevel(configuredLevel.Load())
}

func SetLevel(newLevel LogLevel) {
	configuredLevel.Store(int32(newLevel))
}

// SetRecordingLevel lets an embedding app set the minimum severity for both
// subscribers and stdout, overriding subsequent profile and controller changes.
func SetRecordingLevel(minimum LogLevel) {
	recordingLevel.Store(&minimum)
}

func emit(severity LogLevel, format string, v ...any) {
	minimum := recordingLevel.Load()
	if minimum != nil && severity < *minimum {
		return
	}

	message := fmt.Sprintf(format, v...)
	logCh <- Event{LogLevel: severity, Payload: message}
	// Standalone clients can request any severity over the observable. Their
	// configured level controls stdout independently of those subscriptions.
	if minimum == nil && severity < LogLevel(configuredLevel.Load()) {
		return
	}
	switch severity {
	case INFO:
		log.Infoln(message)
	case WARNING:
		log.Warnln(message)
	case ERROR:
		log.Errorln(message)
	case DEBUG:
		log.Debugln(message)
	}
}
