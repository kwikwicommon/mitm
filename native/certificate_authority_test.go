package mitm

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type memoryRootKeyStore struct {
	mu          sync.Mutex
	keys        map[string][]byte
	stores      int
	storeError  error
	loadErrors  map[string]error
	deleteError error
	interrupt   bool
}

func newMemoryRootKeyStore() *memoryRootKeyStore {
	return &memoryRootKeyStore{keys: make(map[string][]byte), loadErrors: make(map[string]error)}
}

func (*memoryRootKeyStore) Name() string { return "memory_fixture" }

func (store *memoryRootKeyStore) Store(generation string, scalar []byte) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.storeError != nil {
		return store.storeError
	}
	store.stores++
	store.keys[generation] = bytes.Clone(scalar)
	if store.interrupt {
		return ErrRootKeyStore
	}
	return nil
}

func (store *memoryRootKeyStore) Load(generation string, scalar []byte) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	if err := store.loadErrors[generation]; err != nil {
		return err
	}
	key, ok := store.keys[generation]
	if !ok {
		return ErrRootKeyMissing
	}
	copy(scalar, key)
	return nil
}

func (store *memoryRootKeyStore) Delete(generation string) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.deleteError != nil {
		return store.deleteError
	}
	clear(store.keys[generation])
	delete(store.keys, generation)
	return nil
}

func prepareTestCaptureRoot(t *testing.T, authority *CertificateAuthority) *CertificateIdentity {
	t.Helper()
	status, err := authority.Prepare()
	if err != nil {
		t.Fatal(err)
	}
	if status.Pending == nil || status.Diagnostic != nil {
		t.Fatalf("capture root was not prepared: %+v", status)
	}
	return status.Pending
}

func activateTestCaptureRoot(t *testing.T, authority *CertificateAuthority, identity *CertificateIdentity) *x509.Certificate {
	t.Helper()
	status, err := authority.Activate(identity.Generation, strings.ToUpper(identity.Fingerprint))
	if err != nil {
		t.Fatal(err)
	}
	if status.Active == nil || status.Active.Generation != identity.Generation || status.Pending != nil {
		t.Fatalf("capture root was not activated: %+v", status)
	}
	issuer := authority.issuer.Load()
	if issuer == nil {
		t.Fatal("the active issuer was not published")
	}
	return issuer.GetRootCA()
}

func installTestCaptureRoot(t *testing.T) *x509.Certificate {
	t.Helper()
	authority := NewCertificateAuthority(t.TempDir(), newMemoryRootKeyStore())
	root := activateTestCaptureRoot(t, authority, prepareTestCaptureRoot(t, authority))
	previous := captureCertificateAuthority.Swap(authority)
	t.Cleanup(func() { UseCaptureCertificateAuthority(previous) })
	return root
}

func TestCaptureCertificateConcurrentPrepareAndLeafGenerations(t *testing.T) {
	store := newMemoryRootKeyStore()
	authority := NewCertificateAuthority(t.TempDir(), store)
	const callers = 16
	statuses := make(chan CertificateStatus, callers)
	errs := make(chan error, callers)
	for range callers {
		go func() {
			status, err := authority.Prepare()
			statuses <- status
			errs <- err
		}()
	}
	first := (<-statuses).Pending
	for i := 1; i < callers; i++ {
		other := (<-statuses).Pending
		if first == nil || other == nil || other.Generation != first.Generation {
			t.Fatal("concurrent prepares created different generations")
		}
	}
	for range callers {
		if err := <-errs; err != nil {
			t.Fatalf("prepare failed: %v", err)
		}
	}
	if store.stores != 1 || authority.issuer.Load() != nil {
		t.Fatal("pending preparation should store one protected key without enabling signing")
	}
	firstRoot := activateTestCaptureRoot(t, authority, first)
	firstIssuer := authority.issuer.Load()
	leaves := make(chan *tls.Certificate, callers)
	for range callers {
		go func() {
			leaf, err := firstIssuer.GetCert("Capture.Example.")
			leaves <- leaf
			errs <- err
		}()
	}
	firstLeaf := <-leaves
	for i := 1; i < callers; i++ {
		if <-leaves != firstLeaf {
			t.Fatal("concurrent handshakes did not share a leaf certificate")
		}
	}
	for range callers {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	certForIP, err := firstIssuer.GetCert("[::1]")
	if err != nil {
		t.Fatal(err)
	}
	assertLeafRoot(t, firstLeaf, "capture.example", firstRoot)
	assertLeafRoot(t, certForIP, "::1", firstRoot)
	firstLeafPublicKey := firstLeaf.PrivateKey.(crypto.Signer).Public().(interface{ Equal(crypto.PublicKey) bool })
	if firstLeafPublicKey.Equal(firstRoot.PublicKey) || firstLeafPublicKey.Equal(certForIP.Leaf.PublicKey) {
		t.Fatal("the TLS leaf key was shared with another identity")
	}

	second := prepareTestCaptureRoot(t, authority)
	secondRoot := activateTestCaptureRoot(t, authority, second)
	secondLeaf, err := authority.issuer.Load().GetCert("capture.example")
	if err != nil {
		t.Fatal(err)
	}
	assertLeafRoot(t, secondLeaf, "capture.example", secondRoot)
	if secondLeaf.Leaf.CheckSignatureFrom(firstRoot) == nil || firstLeafPublicKey.Equal(secondLeaf.Leaf.PublicKey) {
		t.Fatal("rotation carried over a leaf or its previous root")
	}
	scalar := make([]byte, rootKeyBytes)
	defer clear(scalar)
	if err := store.Load(first.Generation, scalar); !errors.Is(err, ErrRootKeyMissing) {
		t.Fatalf("retired key was retained: %v", err)
	}
	if err := store.Load(second.Generation, scalar); err != nil {
		t.Fatal(err)
	}
	publicState, err := os.ReadFile(filepath.Join(authority.directory, "authority.json"))
	if err != nil {
		t.Fatal(err)
	}
	response, err := json.Marshal(second)
	if err != nil {
		t.Fatal(err)
	}
	for _, data := range [][]byte{publicState, response} {
		if bytes.Contains(data, scalar) || bytes.Contains(data, []byte(base64.StdEncoding.EncodeToString(scalar))) ||
			bytes.Contains(data, []byte("PRIVATE KEY")) {
			t.Fatal("private key material escaped the protected store")
		}
	}
}

func assertLeafRoot(t *testing.T, leaf *tls.Certificate, host string, root *x509.Certificate) {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(root)
	if _, err := leaf.Leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: roots}); err != nil {
		t.Fatalf("unexpected leaf verification failure: %v", err)
	}
	if leaf.Leaf.NotAfter.After(root.NotAfter) || leaf.Leaf.NotBefore.Before(root.NotBefore) {
		t.Fatal("leaf validity exceeds the issuer validity")
	}
}

func TestCaptureCertificateProtectionFailures(t *testing.T) {
	store := newMemoryRootKeyStore()
	authority := NewCertificateAuthority(t.TempDir(), store)
	store.storeError = ErrRootKeyDenied
	if _, err := authority.Prepare(); !errors.Is(err, ErrRootKeyDenied) {
		t.Fatalf("expected protected storage access error: %v", err)
	}
	store.storeError = nil
	first := prepareTestCaptureRoot(t, authority)
	activateTestCaptureRoot(t, authority, first)
	previous := authority.issuer.Load()
	pending := prepareTestCaptureRoot(t, authority)

	for _, fixture := range []struct {
		name string
		err  error
		code string
	}{
		{"locked", ErrRootKeyLocked, "root_key_store_locked"},
		{"denied", ErrRootKeyDenied, "root_key_access_denied"},
		{"lost", ErrRootKeyMissing, "root_key_missing"},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			store.loadErrors[pending.Generation] = fixture.err
			defer delete(store.loadErrors, pending.Generation)
			status, err := authority.Status()
			if err != nil || status.Diagnostic == nil || status.Diagnostic.Generation != pending.Generation ||
				status.Diagnostic.Code != fixture.code {
				t.Fatalf("pending failure not surfaced: %+v, %v", status.Diagnostic, err)
			}
			if _, err := authority.Activate(pending.Generation, pending.Fingerprint); !errors.Is(err, fixture.err) {
				t.Fatalf("failed signer was accepted: %v", err)
			}
			if authority.issuer.Load() != previous {
				t.Fatal("pending failure replaced the active issuer")
			}
		})
	}

	previousKey := store.keys[pending.Generation]
	store.keys[pending.Generation] = bytes.Clone(store.keys[first.Generation])
	if _, err := authority.Activate(pending.Generation, pending.Fingerprint); err == nil ||
		err.(interface{ ErrorCode() string }).ErrorCode() != "root_key_mismatch" {
		t.Fatalf("mismatched signer was accepted: %v", err)
	}
	store.keys[pending.Generation] = previousKey
	if _, err := authority.Activate(pending.Generation, first.Fingerprint); !errors.Is(err, errGeneration) {
		t.Fatalf("a stale fingerprint was accepted: %v", err)
	}
	store.loadErrors[first.Generation] = ErrRootKeyLocked
	status, err := authority.Status()
	if err != nil || status.Diagnostic == nil || status.Diagnostic.Generation != first.Generation || authority.issuer.Load() != nil {
		t.Fatalf("unusable active issuer remained available: %+v %v", status, err)
	}
	delete(store.loadErrors, first.Generation)
	status, err = authority.Status()
	if err != nil || status.Diagnostic != nil || authority.issuer.Load() == nil {
		t.Fatalf("unlock did not restore the active signer: %+v %v", status, err)
	}
}

func TestCaptureCertificateRotationResumesAfterInterruption(t *testing.T) {
	store := newMemoryRootKeyStore()
	authority := NewCertificateAuthority(t.TempDir(), store)
	original := prepareTestCaptureRoot(t, authority)
	activateTestCaptureRoot(t, authority, original)
	previousIssuer := authority.issuer.Load()

	store.interrupt = true
	if _, err := authority.Prepare(); !errors.Is(err, ErrRootKeyStore) {
		t.Fatalf("expected interrupted preparation: %v", err)
	}
	if authority.issuer.Load() != previousIssuer {
		t.Fatal("interrupted preparation stopped the previous issuer")
	}
	store.interrupt = false
	reopened := NewCertificateAuthority(authority.directory, store)
	status, err := reopened.Status()
	if err != nil || status.Active == nil || status.Active.Generation != original.Generation ||
		status.Pending == nil || status.Pending.Generation == original.Generation || status.Diagnostic != nil {
		t.Fatalf("interrupted rotation was not recovered: %+v %v", status, err)
	}
	replacement := status.Pending
	store.deleteError = ErrRootKeyLocked
	status, err = reopened.Activate(replacement.Generation, replacement.Fingerprint)
	if err != nil || status.Active == nil || status.Active.Generation != replacement.Generation ||
		status.Diagnostic == nil || status.Diagnostic.Generation != original.Generation {
		t.Fatalf("rotation did not preserve retryable key cleanup: %+v %v", status, err)
	}
	store.deleteError = nil
	reopened = NewCertificateAuthority(authority.directory, store)
	status, err = reopened.Status()
	if err != nil || status.Diagnostic != nil || status.Active == nil ||
		status.Active.Generation != replacement.Generation || store.keys[original.Generation] != nil {
		t.Fatalf("retired key cleanup was not recovered: %+v %v", status, err)
	}
	status, err = reopened.Delete(replacement.Generation, replacement.Fingerprint)
	if err != nil || status.Active != nil || reopened.issuer.Load() != nil || len(store.keys) != 0 {
		t.Fatalf("active certificate deletion did not remove the signer: %+v %v", status, err)
	}
}

func TestProxyWithoutCaptureCertificateTunnelsTLS(t *testing.T) {
	resetProxyStateForTest()
	t.Cleanup(resetProxyStateForTest)
	previous := captureCertificateAuthority.Swap(nil)
	t.Cleanup(func() { UseCaptureCertificateAuthority(previous) })
	if (captureCA{}).GetRootCA() != nil {
		t.Fatal("an implicit capture certificate is available")
	}
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "origin TLS")
	}))
	defer origin.Close()
	port := reservePort(t)
	if err := StartProxyServer(port); err != nil {
		t.Fatal(err)
	}
	if err := startHTTP3(port); err == nil {
		t.Fatal("HTTP/3 started without an active signing certificate")
	}
	proxyURL, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	transport := origin.Client().Transport.(*http.Transport).Clone()
	transport.Proxy = http.ProxyURL(proxyURL)
	defer transport.CloseIdleConnections()
	response, err := (&http.Client{Transport: transport, Timeout: 5 * time.Second}).Get(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	if len(response.TLS.PeerCertificates) == 0 || !response.TLS.PeerCertificates[0].Equal(origin.Certificate()) {
		t.Error("CONNECT did not preserve the origin certificate")
	}
	assertHTTPResponse(t, response, http.StatusOK, "origin TLS")
}

func TestCaptureCertificateRotationUpdatesRunningTLSListeners(t *testing.T) {
	resetProxyStateForTest()
	t.Cleanup(resetProxyStateForTest)
	preserveHTTP3Policy(t)
	t.Cleanup(stopHTTP3)
	applyCaptureModeJSON(`{"http3DowngradeDomains":[]}`)
	authority := NewCertificateAuthority(t.TempDir(), newMemoryRootKeyStore())
	first := prepareTestCaptureRoot(t, authority)
	firstRoot := activateTestCaptureRoot(t, authority, first)
	previousAuthority := captureCertificateAuthority.Swap(authority)
	t.Cleanup(func() { UseCaptureCertificateAuthority(previousAuthority) })
	reverseProxyRulesMu.RLock()
	previousRules := reverseProxyRules
	reverseProxyRulesMu.RUnlock()
	t.Cleanup(func() {
		reverseProxyRulesMu.Lock()
		reverseProxyRules = previousRules
		reverseProxyRulesMu.Unlock()
	})
	if err := SetReverseProxyRules(`[{"id":"certificate-fixture","enabled":true,"localEntry":true,"matchHost":"127.0.0.1","matchPathPrefix":"/__forcesniff/fixture","matchScheme":"http","targetUrl":"http://127.0.0.1:65535"}]`); err != nil {
		t.Fatal(err)
	}
	port := reservePort(t)
	if err := StartProxyServer(port); err != nil {
		t.Fatal(err)
	}
	if err := startHTTP3(port); err != nil {
		t.Fatal(err)
	}
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	address := fmt.Sprintf("127.0.0.1:%d", port)
	proxyURL, err := url.Parse("http://" + address)
	if err != nil {
		t.Fatal(err)
	}
	runtimeProxyGateway.mu.Lock()
	runtimeProxyGateway.httpTransport.RegisterProtocol("https", origin.Client().Transport)
	if runtimeProxyGateway.http3Transport != nil {
		_ = runtimeProxyGateway.http3Transport.Close()
		runtimeProxyGateway.http3Transport = nil
	}
	runtimeProxyGateway.mu.Unlock()

	checkListeners := func(root *x509.Certificate) *x509.Certificate {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		roots := x509.NewCertPool()
		roots.AddCert(root)
		config := &tls.Config{RootCAs: roots, ServerName: "127.0.0.1"}
		transport := &http.Transport{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: config, DisableKeepAlives: true}
		defer transport.CloseIdleConnections()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := (&http.Client{Transport: transport}).Do(request)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		if response.StatusCode != http.StatusNoContent || response.TLS == nil {
			t.Fatalf("unexpected CONNECT response: %s", response.Status)
		}
		connectLeaf := response.TLS.PeerCertificates[0]

		var dialer tls.Dialer
		dialer.Config = config.Clone()
		reverse, err := dialer.DialContext(ctx, "tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		reverseLeaf := reverse.(*tls.Conn).ConnectionState().PeerCertificates[0]
		_ = reverse.Close()
		if !connectLeaf.Equal(reverseLeaf) {
			t.Fatal("CONNECT and reverse TLS did not share a leaf")
		}

		quicConfig := config.Clone()
		quicConfig.ServerName = "localhost"
		quicConfig.NextProtos = []string{http3.NextProtoH3}
		connection, err := quic.DialAddr(ctx, address, quicConfig, nil)
		if err != nil {
			t.Fatal(err)
		}
		quicLeaf := connection.ConnectionState().TLS.PeerCertificates[0]
		_ = connection.CloseWithError(0, "")
		if err := quicLeaf.CheckSignatureFrom(root); err != nil {
			t.Fatalf("QUIC certificate was issued by a different root: %v", err)
		}
		return connectLeaf
	}
	firstLeaf := checkListeners(firstRoot)
	next := prepareTestCaptureRoot(t, authority)
	nextRoot := activateTestCaptureRoot(t, authority, next)
	nextLeaf := checkListeners(nextRoot)
	if nextLeaf.Equal(firstLeaf) || nextLeaf.CheckSignatureFrom(firstRoot) == nil {
		t.Fatal("running listeners served the previous capture issuer after rotation")
	}
}
