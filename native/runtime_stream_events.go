package mitm

import (
	"sync/atomic"
	"time"
)

var nativeCallbackIDCounter int64 = time.Now().UnixNano()

func nextNativeEventID() int64 {
	return atomic.AddInt64(&nativeCallbackIDCounter, 1)
}

func nextNativeStreamMessageID() int64 {
	return atomic.AddInt64(&nativeCallbackIDCounter, 1)
}
