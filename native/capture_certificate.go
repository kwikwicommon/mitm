package mitm

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/golang/groupcache/lru"
	"github.com/golang/groupcache/singleflight"
)

var captureCertificateAuthority atomic.Pointer[CertificateAuthority]

func UseCaptureCertificateAuthority(authority *CertificateAuthority) {
	captureCertificateAuthority.Store(authority)
}

func currentCaptureCA() *ForceSniffCA {
	authority := captureCertificateAuthority.Load()
	if authority == nil {
		return nil
	}
	ca := authority.issuer.Load()
	if ca == nil || !certificateValidAt(ca.rootCert, time.Now()) {
		return nil
	}
	return ca
}

func CaptureCertificateAvailable() bool {
	return currentCaptureCA() != nil
}

// RefreshCaptureCertificateListeners reconciles HTTP/3 after a signing
// capability change. Rotation between usable generations requires no restart.
func RefreshCaptureCertificateListeners() {
	proxyMu.Lock()
	defer proxyMu.Unlock()
	captureModes.mu.Lock()
	port := captureModes.port
	consumer := captureModes.consumer
	captureModes.mu.Unlock()
	if port != 0 {
		if !CaptureCertificateAvailable() {
			stopHTTP3()
		}
		noteProxyListening(port, consumer)
	}
}

// The same adapter is wired into TCP, local reverse TLS and QUIC.
type captureCA struct{}

func (captureCA) GetRootCA() *x509.Certificate {
	if ca := currentCaptureCA(); ca != nil {
		return ca.GetRootCA()
	}
	return nil
}

func (captureCA) GetCert(host string) (*tls.Certificate, error) {
	if ca := currentCaptureCA(); ca != nil {
		return ca.GetCert(host)
	}
	return nil, certificateFailure("certificate_unavailable", "No usable ForceSniff capture certificate is active.")
}

type ForceSniffCA struct {
	rootCert   *x509.Certificate
	withSigner func(func(crypto.Signer) error) error
	cache      *lru.Cache
	group      singleflight.Group
	cacheMu    sync.Mutex
	signing    chan struct{}
}

func newForceSniffCA(root *x509.Certificate, withSigner func(func(crypto.Signer) error) error) *ForceSniffCA {
	return &ForceSniffCA{rootCert: root, withSigner: withSigner, cache: lru.New(100), signing: make(chan struct{}, 8)}
}

func (ca *ForceSniffCA) GetRootCA() *x509.Certificate {
	return ca.rootCert
}

func (ca *ForceSniffCA) cachedLeaf(key string) *tls.Certificate {
	ca.cacheMu.Lock()
	defer ca.cacheMu.Unlock()
	if entry, ok := ca.cache.Get(key); ok {
		leaf := entry.(*tls.Certificate)
		if certificateValidAt(leaf.Leaf, time.Now()) {
			return leaf
		}
		ca.cache.Remove(key)
	}
	return nil
}

func (ca *ForceSniffCA) GetCert(commonName string) (*tls.Certificate, error) {
	if !certificateValidAt(ca.rootCert, time.Now()) {
		return nil, certificateFailure("certificate_expired", "The capture certificate is outside its validity period.")
	}
	profile := buildLeafCertificateProfile(commonName)
	if profile.CommonName == "" || len(profile.CommonName) > 253 {
		return nil, certificateFailure("invalid_certificate_name", "The requested certificate name is invalid.")
	}
	if leaf := ca.cachedLeaf(profile.CacheKey); leaf != nil {
		return leaf, nil
	}
	value, err := ca.group.Do(profile.CacheKey, func() (any, error) {
		if leaf := ca.cachedLeaf(profile.CacheKey); leaf != nil {
			return leaf, nil
		}
		ca.signing <- struct{}{}
		defer func() { <-ca.signing }()
		leaf, err := ca.issueLeaf(profile)
		if err == nil {
			ca.cacheMu.Lock()
			ca.cache.Add(profile.CacheKey, leaf)
			ca.cacheMu.Unlock()
		}
		return leaf, err
	})
	if err != nil {
		return nil, err
	}
	return value.(*tls.Certificate), nil
}

type leafCertificateProfile struct {
	CommonName  string
	CacheKey    string
	DNSNames    []string
	IPAddresses []net.IP
}

func buildLeafCertificateProfile(commonName string) leafCertificateProfile {
	trimmedCommonName := strings.TrimSpace(commonName)
	ipCandidate := strings.TrimPrefix(trimmedCommonName, "[")
	ipCandidate = strings.TrimSuffix(ipCandidate, "]")
	if ip := net.ParseIP(ipCandidate); ip != nil {
		ipText := ip.String()
		return leafCertificateProfile{
			CommonName:  ipText,
			CacheKey:    "ip:" + ipText + "|san:ip:" + ipText,
			IPAddresses: []net.IP{ip},
		}
	}

	normalizedDNSName := strings.TrimSuffix(strings.ToLower(trimmedCommonName), ".")
	if normalizedDNSName == "" {
		normalizedDNSName = trimmedCommonName
	}

	return leafCertificateProfile{
		CommonName: normalizedDNSName,
		CacheKey:   "dns:" + normalizedDNSName + "|san:dns:" + normalizedDNSName,
		DNSNames:   []string{normalizedDNSName},
	}
}

func (ca *ForceSniffCA) issueLeaf(profile leafCertificateProfile) (*tls.Certificate, error) {
	serial, err := randomCertificateSerialNumber()
	if err != nil {
		return nil, err
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: profile.CommonName, Organization: []string{"ForceSniff Proxy"}},
		NotBefore:    maxTime(now.Add(-time.Hour), ca.rootCert.NotBefore),
		NotAfter:     minTime(now.Add(30*24*time.Hour), ca.rootCert.NotAfter),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     profile.DNSNames,
		IPAddresses:  profile.IPAddresses,
	}
	var der []byte
	err = ca.withSigner(func(signer crypto.Signer) error {
		var signErr error
		der, signErr = x509.CreateCertificate(rand.Reader, template, ca.rootCert, leafKey.Public(), signer)
		return signErr
	})
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: leafKey, Leaf: leaf}, nil
}

func minTime(first, second time.Time) time.Time {
	if first.Before(second) {
		return first
	}
	return second
}

func maxTime(first, second time.Time) time.Time {
	if first.After(second) {
		return first
	}
	return second
}

func certificateValidAt(certificate *x509.Certificate, at time.Time) bool {
	return !at.Before(certificate.NotBefore) && at.Before(certificate.NotAfter)
}

func randomCertificateSerialNumber() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	if serialNumber.Sign() <= 0 {
		return big.NewInt(1), nil
	}
	return serialNumber, nil
}
