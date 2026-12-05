package mitm

import (
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/quic-go/quic-go/http3"
)

// A revision uses its own connection pool. A published DNS or mTLS change
// cannot reuse an old revision's connection to the same destination.
type policyTransportPool struct {
	mu      sync.Mutex
	retired bool
	entries map[*http.Transport]*policyTransports
}

type policyTransports struct {
	http  *http.Transport
	http3 *http3.Transport
	users int
}

func (pool *policyTransportPool) acquire(base *http.Transport, quic *http3.Transport) (*policyTransports, func()) {
	pool.mu.Lock()
	entry := pool.entries[base]
	if entry == nil {
		entry = &policyTransports{http: base.Clone()}
		entry.http.IdleConnTimeout = 30 * time.Second
		if quic != nil {
			entry.http3 = &http3.Transport{
				TLSClientConfig: quic.TLSClientConfig.Clone(),
				Dial:            quic.Dial,
			}
		}
		if pool.entries == nil {
			pool.entries = make(map[*http.Transport]*policyTransports)
		}
		pool.entries[base] = entry
	}
	entry.users++
	pool.mu.Unlock()
	return entry, func() {
		pool.mu.Lock()
		defer pool.mu.Unlock()
		entry.users--
		if entry.users == 0 && pool.retired && pool.entries[base] == entry {
			delete(pool.entries, base)
			entry.close()
		}
	}
}

func (pool *policyTransportPool) retire() {
	pool.mu.Lock()
	defer pool.mu.Unlock()
	pool.retired = true
	for key, entry := range pool.entries {
		entry.http.CloseIdleConnections()
		if entry.users == 0 {
			delete(pool.entries, key)
			entry.close()
		}
	}
}

func (pool *policyTransportPool) stop() {
	pool.mu.Lock()
	defer pool.mu.Unlock()
	for key, entry := range pool.entries {
		delete(pool.entries, key)
		entry.close()
	}
}

func (entry *policyTransports) close() {
	entry.http.CloseIdleConnections()
	if entry.http3 != nil {
		_ = entry.http3.Close()
	}
}

type policyTransportBody struct {
	io.ReadCloser
	release func()
	once    sync.Once
}

func (body *policyTransportBody) Close() error {
	err := body.ReadCloser.Close()
	body.once.Do(body.release)
	return err
}
