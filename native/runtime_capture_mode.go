package mitm

import (
	"encoding/json"
	"log"
	"strings"
	"sync"
)

// TUN, Wintun, and FakeIP live in github.com/kwikwicommon/tune.
// This runtime only records capture-mode status and starts HTTP/3 / process policy.

type captureModeConfig struct {
	Mode                  string   `json:"mode"`
	HTTP3                 *bool    `json:"http3"`
	Targeted              *bool    `json:"targeted"`
	Allowlist             []string `json:"allowlist"`
	HTTP3DowngradeDomains []string `json:"http3DowngradeDomains"`
}

type captureModeState struct {
	mu                    sync.Mutex
	enhanced              bool
	explicitHTTP3         *bool
	targeted              bool
	allowlist             []string
	http3DowngradeDomains []string
	port                  int
	consumer              *runtimeEventConsumer
	lastStatus            string
}

var captureModes captureModeState

func applyCaptureModeJSON(raw string) string {
	trimmed := strings.TrimSpace(raw)
	captureModes.mu.Lock()
	if trimmed != "" {
		var cfg captureModeConfig
		if err := json.Unmarshal([]byte(trimmed), &cfg); err != nil {
			status := "capture mode rejected: " + err.Error()
			captureModes.lastStatus = status
			captureModes.mu.Unlock()
			return status
		}
		domains, err := normalizeHTTP3DowngradeDomains(cfg.HTTP3DowngradeDomains)
		if err != nil {
			status := "capture mode rejected: " + err.Error()
			captureModes.lastStatus = status
			captureModes.mu.Unlock()
			return status
		}
		switch strings.ToLower(strings.TrimSpace(cfg.Mode)) {
		case "", "systemproxy", "system_proxy", "system-proxy":
			captureModes.enhanced = false
		case "enhanced", "extension", "tun", "extension/tun":
			captureModes.enhanced = true
		default:
			status := "capture mode rejected: unknown mode " + cfg.Mode
			captureModes.lastStatus = status
			captureModes.mu.Unlock()
			return status
		}
		if cfg.HTTP3 != nil {
			value := *cfg.HTTP3
			captureModes.explicitHTTP3 = &value
		}
		if cfg.Targeted != nil {
			captureModes.targeted = *cfg.Targeted
		}
		if cfg.Allowlist != nil {
			captureModes.allowlist = append([]string(nil), cfg.Allowlist...)
		}
		if cfg.HTTP3DowngradeDomains != nil {
			captureModes.http3DowngradeDomains = domains
		}
	}
	enhanced := captureModes.enhanced
	explicit := captureModes.explicitHTTP3
	targeted := captureModes.targeted
	allowlist := append([]string(nil), captureModes.allowlist...)
	port := captureModes.port
	consumer := captureModes.consumer
	captureModes.mu.Unlock()
	closeDowngradedHTTP3Connections()

	setProcessPolicy(targeted, allowlist)
	status := reconcileCaptureListeners(port, enhanced, explicit, targeted, consumer)
	captureModes.mu.Lock()
	captureModes.lastStatus = status
	captureModes.mu.Unlock()
	log.Printf("[PROXY] %s", status)
	return status
}

func noteProxyListening(port int, consumer *runtimeEventConsumer) {
	captureModes.mu.Lock()
	captureModes.port = port
	captureModes.consumer = consumer
	enhanced := captureModes.enhanced
	explicit := captureModes.explicitHTTP3
	targeted := captureModes.targeted
	captureModes.mu.Unlock()
	status := reconcileCaptureListeners(port, enhanced, explicit, targeted, consumer)
	captureModes.mu.Lock()
	captureModes.lastStatus = status
	captureModes.mu.Unlock()
}

func noteProxyStopped() {
	stopHTTP3()
	captureModes.mu.Lock()
	captureModes.port = 0
	captureModes.consumer = nil
	if captureModes.enhanced {
		captureModes.lastStatus = "mode=enhanced; proxy stopped; http3: off; tun: off"
	} else {
		captureModes.lastStatus = "mode=systemProxy; http3: off; tun: off"
	}
	captureModes.mu.Unlock()
}

func currentCaptureModeStatus() string {
	captureModes.mu.Lock()
	defer captureModes.mu.Unlock()
	if captureModes.lastStatus == "" {
		return "mode=systemProxy; http3: off; tun: off"
	}
	return captureModes.lastStatus
}

func captureModeStateJSON() string {
	http3State.mu.Lock()
	listening := http3State.server != nil
	http3State.mu.Unlock()
	mobileHTTP3Sources.Lock()
	sources := len(mobileHTTP3Sources.sessions)
	mobileHTTP3Sources.Unlock()
	captureModes.mu.Lock()
	state := map[string]any{"workerPanics": workerPanics.Load(), "http3Listening": listening, "port": captureModes.port, "mobileHttp3Sources": sources}
	captureModes.mu.Unlock()
	encoded, _ := json.Marshal(state)
	return string(encoded)
}

func reconcileCaptureListeners(port int, enhanced bool, explicit *bool, targeted bool, consumer *runtimeEventConsumer) string {
	notes := make([]string, 0, 4)
	if enhanced {
		notes = append(notes, "mode=enhanced")
	} else {
		notes = append(notes, "mode=systemProxy")
	}
	if targeted {
		notes = append(notes, "process-bypass=targeted")
	} else {
		notes = append(notes, "process-bypass=all-apps")
	}
	if http3ShouldListen(enhanced, explicit) {
		if port <= 0 {
			notes = append(notes, "http3: armed until the proxy listens")
		} else if err := startHTTP3ForConsumer(port, consumer); err != nil {
			notes = append(notes, "http3: "+err.Error())
		} else {
			notes = append(notes, "http3: listening")
		}
	} else {
		stopHTTP3()
		notes = append(notes, "http3: off")
	}
	notes = append(notes, "tun: off")
	return strings.Join(notes, "; ")
}
