package log

import (
	"context"
	"fmt"

	L "github.com/metacubex/sing/common/logger"
)

// Format sing messages only when the recording level admits the event.
type singMessage []any

func (m singMessage) String() string { return fmt.Sprint([]any(m)...) }

type singLogger struct{}

func (l singLogger) TraceContext(ctx context.Context, args ...any) {
	Debugln("%s", singMessage(args))
}

func (l singLogger) DebugContext(ctx context.Context, args ...any) {
	Debugln("%s", singMessage(args))
}

func (l singLogger) InfoContext(ctx context.Context, args ...any) {
	Infoln("%s", singMessage(args))
}

func (l singLogger) WarnContext(ctx context.Context, args ...any) {
	Warnln("%s", singMessage(args))
}

func (l singLogger) ErrorContext(ctx context.Context, args ...any) {
	Errorln("%s", singMessage(args))
}

func (l singLogger) FatalContext(ctx context.Context, args ...any) {
	Fatalln("%s", singMessage(args))
}

func (l singLogger) PanicContext(ctx context.Context, args ...any) {
	Fatalln("%s", singMessage(args))
}

func (l singLogger) Trace(args ...any) {
	Debugln("%s", singMessage(args))
}

func (l singLogger) Debug(args ...any) {
	Debugln("%s", singMessage(args))
}

func (l singLogger) Info(args ...any) {
	Infoln("%s", singMessage(args))
}

func (l singLogger) Warn(args ...any) {
	Warnln("%s", singMessage(args))
}

func (l singLogger) Error(args ...any) {
	Errorln("%s", singMessage(args))
}

func (l singLogger) Fatal(args ...any) {
	Fatalln("%s", singMessage(args))
}

func (l singLogger) Panic(args ...any) {
	Fatalln("%s", singMessage(args))
}

type singInfoToDebugLogger struct {
	singLogger
}

func (l singInfoToDebugLogger) InfoContext(ctx context.Context, args ...any) {
	Debugln("%s", singMessage(args))
}

func (l singInfoToDebugLogger) Info(args ...any) {
	Debugln("%s", singMessage(args))
}

var SingLogger L.ContextLogger = singLogger{}
var SingInfoToDebugLogger L.ContextLogger = singInfoToDebugLogger{}
