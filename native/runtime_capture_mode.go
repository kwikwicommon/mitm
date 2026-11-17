package main

import (
	"encoding/json"
	"log"
	"strings"
	"sync"
)

// TUN, Wintun, and FakeIP live in github.com/kwikwicommon/tune.
// This runtime only records capture-mode status and starts HTTP/3 / process policy.

type captureModeConfig struct {
	Mode      string   `json:"mode"`
	HTTP3     *bool    `json:"http3"`
	Targeted  *bool    `json:"targeted"`
	Allowlist []string `json:"allowlist"`
}

type captureModeState struct {
	mu            sync.Mutex
	enhanced      bool
	explicitHTTP3 *bool
	targeted      bool
	allowlist     []string
	port          int
	lastStatus    string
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
	}
	enhanced := captureModes.enhanced
	explicit := captureModes.explicitHTTP3
	targeted := captureModes.targeted
	allowlist := append([]string(nil), captureModes.allowlist...)
	port := captureModes.port
	captureModes.mu.Unlock()

	setProcessPolicy(targeted, allowlist)
	status := reconcileCaptureListeners(port, enhanced, explicit, targeted)
	captureModes.mu.Lock()
	captureModes.lastStatus = status
	captureModes.mu.Unlock()
	log.Printf("[PROXY] %s", status)
	return status
}

func noteProxyListening(port int) {
	captureModes.mu.Lock()
	captureModes.port = port
	enhanced := captureModes.enhanced
	explicit := captureModes.explicitHTTP3
	targeted := captureModes.targeted
	captureModes.mu.Unlock()
	status := reconcileCaptureListeners(port, enhanced, explicit, targeted)
	captureModes.mu.Lock()
	captureModes.lastStatus = status
	captureModes.mu.Unlock()
}

func noteProxyStopped() {
	stopHTTP3()
	captureModes.mu.Lock()
	captureModes.port = 0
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

func reconcileCaptureListeners(port int, enhanced bool, explicit *bool, targeted bool) string {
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
		} else if err := startHTTP3(port); err != nil {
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
