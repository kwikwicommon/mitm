package mitm

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
)

var (
	testCallbacks sync.WaitGroup
	cacheMutex    sync.Mutex
	requestCache  []RequestData
	responseCache []ResponseData
)

func TestCaptureEventConsumerRejectsRetiredProducers(t *testing.T) {
	ClearRuntimeEventSink()
	t.Cleanup(ClearRuntimeEventSink)

	var previousCalls, currentCalls int
	SetRuntimeEventSink(func(_ int64, _, _ string) bool {
		previousCalls++
		return true
	})
	oldContext := withRuntimeEventConsumer(context.Background(), captureRuntimeEventConsumer())
	oldConsumer := runtimeEventConsumerFromContext(oldContext)
	if !oldConsumer.dispatch(1, "request_observe", "{}") {
		t.Fatal("the active consumer rejected its producer")
	}

	SetRuntimeEventSink(func(_ int64, _, _ string) bool {
		currentCalls++
		return true
	})
	if runtimeEventConsumerFromContext(oldContext).dispatch(2, "request_observe", "{}") {
		t.Fatal("a producer from the previous capture reached the new consumer")
	}
	if oldConsumer.registerPendingAction(2, make(chan Action, 1)) {
		t.Fatal("a producer from the previous capture registered a pending action")
	}
	withoutConsumerAtStartup := withRuntimeEventConsumer(context.Background(), nil)
	if runtimeEventConsumerFromContext(withoutConsumerAtStartup).dispatch(3, "request_observe", "{}") {
		t.Fatal("a producer started without a consumer adopted a later one")
	}

	current := captureRuntimeEventConsumer()
	if !current.dispatch(4, "request_observe", "{}") || previousCalls != 1 || currentCalls != 1 {
		t.Fatalf("unexpected event counts for retired and active consumers: %d, %d", previousCalls, currentCalls)
	}
}

func SetDartCallback(callback func(int64, string, string)) {
	SetRuntimeEventSink(func(id int64, kind, payload string) bool {
		testCallbacks.Add(1)
		go func() {
			defer testCallbacks.Done()
			callback(id, kind, payload)
		}()
		return true
	})
}

func ClearDartCallback() {
	ClearRuntimeEventSink()
	testCallbacks.Wait()
}

func recordObservedTrafficForTest() {
	SetRequestInterceptionEnabled(false)
	SetRuntimeEventSink(func(id int64, kind, payload string) bool {
		cacheMutex.Lock()
		defer cacheMutex.Unlock()
		switch kind {
		case "request", "request_observe":
			var request RequestData
			if json.Unmarshal([]byte(payload), &request) == nil {
				requestCache = append(requestCache, request)
			}
			if kind == "request" {
				ResumeRequest(id, `{"type":"continue"}`)
			}
		case "response", "response_observe":
			var response ResponseData
			if json.Unmarshal([]byte(payload), &response) == nil {
				responseCache = append(responseCache, response)
			}
		}
		return true
	})
}
