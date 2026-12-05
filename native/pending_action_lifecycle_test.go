package mitm

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestPendingActionLifecycle(t *testing.T) {
	notifications := make(chan map[string]string, 100)
	SetDartCallback(func(id int64, kind string, payload string) {
		if kind == "pending_complete" {
			var event map[string]string
			if json.Unmarshal([]byte(payload), &event) == nil {
				notifications <- event
			}
		}
	})
	defer ClearDartCallback()
	cases := []struct {
		name     string
		cancel   bool
		action   string
		expected string
		reason   string
	}{
		{"deadline", false, "", "continue", "timeout"},
		{"cancel", true, "", "drop", "cancelled"},
		{"manual", false, "drop", "drop", "action"},
	}
	for index, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id := int64(80000 + index)
			ch := make(chan Action, 1)
			pendingRequests.Store(id, ch)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.cancel {
				cancel()
			}
			if tc.action != "" {
				completePendingRequest(id, Action{Type: tc.action})
			}
			result := waitForPendingActionWithContext(ctx, id, ch, "request", time.Millisecond)
			if result.Type != tc.expected {
				t.Fatalf("action = %s", result.Type)
			}
			if _, exists := pendingRequests.Load(id); exists {
				t.Fatal("pending not drained")
			}
			if completePendingRequest(id, Action{Type: "continue"}) {
				t.Fatal("late action accepted")
			}
			select {
			case event := <-notifications:
				if event["action"] != tc.expected || event["reason"] != tc.reason {
					t.Fatalf("notification = %v", event)
				}
			case <-time.After(time.Second):
				t.Fatal("missing completion notification")
			}
		})
	}
}

func TestPendingHoldRetainsNativeFallbackPolicy(t *testing.T) {
	const id int64 = 80010
	ch := make(chan Action, 1)
	pendingRequests.Store(id, ch)
	ResumeRequest(id, `{"type":"hold","timeoutMs":1,"timeoutAction":"drop"}`)
	if _, exists := pendingRequests.Load(id); !exists {
		t.Fatal("hold removed pending request")
	}
	result := waitForPendingActionWithContext(context.Background(), id, ch, "request", time.Millisecond)
	if result.Type != "drop" {
		t.Fatalf("native timeout policy = %s", result.Type)
	}
}

func TestPendingStopDrainsFiftyWaiters(t *testing.T) {
	results := make(chan Action, 50)
	for index := 0; index < 50; index++ {
		id := int64(80100 + index)
		ch := make(chan Action, 1)
		pendingRequests.Store(id, ch)
		go func() {
			results <- waitForPendingActionWithContext(context.Background(), id, ch, "request", time.Second)
		}()
	}
	if released := releaseAllPendingRequests(Action{Type: "continue"}); released != 50 {
		t.Fatalf("released = %d", released)
	}
	for index := 0; index < 50; index++ {
		select {
		case result := <-results:
			if result.Type != "continue" {
				t.Fatal(result.Type)
			}
		case <-time.After(time.Second):
			t.Fatal("waiter retained")
		}
	}
}

func TestPendingFinalActionReplacesQueuedHold(t *testing.T) {
	const id int64 = 80200
	ch := make(chan Action, 1)
	pendingRequests.Store(id, ch)
	ResumeRequest(id, `{"type":"hold","timeoutMs":30000,"timeoutAction":"drop"}`)
	ResumeRequest(id, `{"type":"continue"}`)
	result := waitForPendingActionWithContext(context.Background(), id, ch, "request", time.Millisecond)
	if result.Type != "continue" {
		t.Fatalf("final action lost behind hold: %s", result.Type)
	}
}
