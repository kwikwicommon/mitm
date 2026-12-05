package mitm

// SetProxyListenPolicy updates the existing listener policy.
func SetProxyListenPolicy(config string) error { return setProxyListenPolicy(config) }

// SetGatewayDomainRules updates the Go gateway's domain rules.
func SetGatewayDomainRules(config string) error { return setGatewayDomainRules(config) }

// ApplyCaptureModeJSON applies the current proxy capture settings.
func ApplyCaptureModeJSON(config string) string { return applyCaptureModeJSON(config) }

// CaptureModeStatus is the current listener status for the host.
func CaptureModeStatus() string { return currentCaptureModeStatus() }

// CaptureModeStateJSON reports current listener capabilities.
func CaptureModeStateJSON() string { return captureModeStateJSON() }

// ReleasePendingRequests lets held traffic continue after its consumer closes.
func ReleasePendingRequests() {
	releasePublishedBreakpoints("consumer_closed")
	releaseAllPendingRequests(Action{Type: "continue"})
}

// HasPendingRequestAction reports whether an event is waiting for a decision.
func HasPendingRequestAction(id int64) bool {
	if _, pending := nativeBreakpoints.Load(id); pending {
		return true
	}
	_, pending := pendingRequests.Load(id)
	return pending
}

// MobileHTTP3Endpoint describes a leased companion listener.
type MobileHTTP3Endpoint struct {
	ID      uint64 `json:"id"`
	Address string `json:"address"`
}

// StartMobileHTTP3 starts a device-specific loopback listener.
func StartMobileHTTP3(deviceID string) (MobileHTTP3Endpoint, error) {
	source, err := startMobileHTTP3Source(deviceID)
	if err != nil {
		return MobileHTTP3Endpoint{}, err
	}
	return MobileHTTP3Endpoint{ID: source.ID, Address: source.Address}, nil
}

// StopMobileHTTP3 releases the matching listener.
func StopMobileHTTP3(id uint64) { stopMobileHTTP3Source(id) }

// HasPublishedPolicy reports whether the runtime has installed a rule program.
func HasPublishedPolicy() bool { return activePolicy.Load() != nil }
