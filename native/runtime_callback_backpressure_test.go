package main

import (
	"sync/atomic"
	"testing"
	"time"
)

func TestDartCallbackSlowConsumerBackpressure(t *testing.T) {
	resetProxyStateForTest()
	release := make(chan struct{})
	t.Cleanup(func() { close(release); resetProxyStateForTest() })
	entered := make(chan struct{}, cap(dartCallbackSlots)+1)
	var active atomic.Int32
	var peak atomic.Int32
	SetDartCallback(func(_ int64, _ string, _ string) {
		current := active.Add(1)
		for {
			old := peak.Load()
			if current <= old || peak.CompareAndSwap(old, current) {
				break
			}
		}
		entered <- struct{}{}
		<-release
		active.Add(-1)
	})
	for i := 0; i < cap(dartCallbackSlots); i++ {
		if !dispatchDartCallback(int64(i), "grpc_message", "payload") {
			t.Fatal("callback missing")
		}
	}
	for i := 0; i < cap(dartCallbackSlots); i++ {
		<-entered
	}
	dispatched := make(chan struct{})
	go func() { dispatchDartCallback(1000, "grpc_message", "payload"); close(dispatched) }()
	select {
	case <-dispatched:
		t.Fatal("slow consumer did not apply backpressure")
	case <-time.After(20 * time.Millisecond):
	}
	release <- struct{}{}
	select {
	case <-dispatched:
	case <-time.After(time.Second):
		t.Fatal("producer did not resume")
	}
	if peak.Load() > int32(cap(dartCallbackSlots)) {
		t.Fatalf("concurrency=%d", peak.Load())
	}
}
