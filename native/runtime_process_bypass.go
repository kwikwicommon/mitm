package mitm

import (
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

type processBypassState struct {
	mu       sync.RWMutex
	targeted bool
	allow    map[string]struct{}
}

var (
	processBypass = processBypassState{allow: map[string]struct{}{}}
	// lookupProcessNameFn is replaced by tests. Production files provide lookupProcessName.
	lookupProcessNameFn = lookupProcessName
)

func setProcessPolicy(targeted bool, allowlist []string) {
	next := make(map[string]struct{}, len(allowlist))
	for _, name := range allowlist {
		key := normalizeProcessName(name)
		if key != "" {
			next[key] = struct{}{}
		}
	}
	processBypass.mu.Lock()
	processBypass.targeted = targeted
	processBypass.allow = next
	processBypass.mu.Unlock()
}

func processAllowsMitm(req *http.Request) bool {
	if mobileTunnelConnect(req) {
		return true
	}
	processBypass.mu.RLock()
	targeted := processBypass.targeted
	processBypass.mu.RUnlock()
	if !targeted {
		return true
	}
	if req == nil {
		return false
	}
	port := clientSourcePort(req)
	if port <= 0 {
		return false
	}
	name := resolveProcessName(port)
	if strings.TrimSpace(name) == "" {
		return false
	}
	return processAllowContains(name)
}

const (
	processCacheTTL   = 3 * time.Second
	processCacheLimit = 256
)

type processNameEntry struct {
	name string
	at   time.Time
}

var processNames = struct {
	mu    sync.Mutex
	order []int
	items map[int]processNameEntry
}{items: map[int]processNameEntry{}}

func resetProcessNameCache() {
	processNames.mu.Lock()
	processNames.order = nil
	processNames.items = map[int]processNameEntry{}
	processNames.mu.Unlock()
}

// primeProcessCache records the owning process as soon as the proxy accepts
// the socket. Short-lived tools such as curl can exit before a later lookup.
var processWorkers = make(chan struct{}, 2)

func primeProcessCache(addr net.Addr) {
	processBypass.mu.RLock()
	targeted := processBypass.targeted
	processBypass.mu.RUnlock()
	if !targeted { return }
	port := portOfAddr(addr)
	if port <= 0 {
		return
	}
	select {
	case processWorkers <- struct{}{}:
		safeGo("process-owner", func() {
			defer func() { <-processWorkers }()
			captureProcessPort(port)
		}, nil)
	default:
	}
}

func captureProcessPort(port int) {
	if port <= 0 {
		return
	}
	if name, ok := cachedProcessName(port, time.Now()); ok && strings.TrimSpace(name) != "" {
		return
	}
	name, err := lookupProcessNameFn(port)
	if err != nil || strings.TrimSpace(name) == "" {
		return
	}
	rememberProcessName(port, name, time.Now())
}

func resolveProcessName(port int) string {
	if name, ok := cachedProcessName(port, time.Now()); ok {
		return name
	}
	name, err := lookupProcessNameFn(port)
	if err != nil || strings.TrimSpace(name) == "" {
		return ""
	}
	rememberProcessName(port, name, time.Now())
	return name
}

func rememberProcessName(port int, name string, at time.Time) {
	if port <= 0 || strings.TrimSpace(name) == "" {
		return
	}
	processNames.mu.Lock()
	defer processNames.mu.Unlock()
	if _, exists := processNames.items[port]; exists {
		processNames.order = removePort(processNames.order, port)
	}
	processNames.items[port] = processNameEntry{name: name, at: at}
	processNames.order = append(processNames.order, port)
	for len(processNames.order) > processCacheLimit {
		evicted := processNames.order[0]
		processNames.order = processNames.order[1:]
		delete(processNames.items, evicted)
	}
}

func cachedProcessName(port int, now time.Time) (string, bool) {
	processNames.mu.Lock()
	defer processNames.mu.Unlock()
	entry, ok := processNames.items[port]
	if !ok {
		return "", false
	}
	if now.Sub(entry.at) > processCacheTTL {
		processNames.order = removePort(processNames.order, port)
		delete(processNames.items, port)
		return "", false
	}
	processNames.order = append(removePort(processNames.order, port), port)
	return entry.name, true
}

func removePort(order []int, port int) []int {
	next := make([]int, 0, len(order))
	for _, item := range order {
		if item != port {
			next = append(next, item)
		}
	}
	return next
}

func portOfAddr(addr net.Addr) int {
	if addr == nil {
		return 0
	}
	return portFromHostPort(addr.String())
}

func processAllowContains(name string) bool {
	key := normalizeProcessName(name)
	base := normalizeProcessName(processBaseName(name))
	processBypass.mu.RLock()
	defer processBypass.mu.RUnlock()
	if _, ok := processBypass.allow[key]; ok {
		return true
	}
	if base != "" {
		if _, ok := processBypass.allow[base]; ok {
			return true
		}
	}
	return false
}

func normalizeProcessName(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

func processBaseName(name string) string {
	name = strings.ReplaceAll(name, "\\", "/")
	if slash := strings.LastIndex(name, "/"); slash >= 0 {
		return name[slash+1:]
	}
	return name
}

func clientSourcePort(req *http.Request) int {
	if req == nil || req.RemoteAddr == "" {
		return 0
	}
	return portFromHostPort(req.RemoteAddr)
}

func portFromHostPort(address string) int {
	_, portText, err := net.SplitHostPort(address)
	if err != nil {
		return 0
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port <= 0 || port > 65535 {
		return 0
	}
	return port
}
