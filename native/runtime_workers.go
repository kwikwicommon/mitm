package mitm

import (
	"context"
	"fmt"
	"log/slog"
	"sync/atomic"
)

var workerPanics atomic.Uint64

// No exception text or request data is included in production diagnostics.
func guardedWorker(name string, run func(), failed func()) func() {
	return func() {
		defer func() {
			if recover() != nil {
				workerPanics.Add(1)
				slog.Error("Proxy worker failed", "worker", name)
				if failed != nil {
					failed()
				}
			}
		}()
		run()
	}
}

func safeGo(name string, run func(), failed func()) {
	go guardedWorker(name, run, failed)()
}

func debugProxy(format string, args ...any) {
	logger := slog.Default()
	if logger.Enabled(context.Background(), slog.LevelDebug) {
		logger.Debug(fmt.Sprintf(format, args...))
	}
}
