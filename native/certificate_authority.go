package mitm

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	rootKeyBytes             = 32
	maxCertificateStateBytes = 128 << 10
	maxRetiredGenerations    = 32
)

var (
	ErrRootKeyMissing = certificateFailure("root_key_missing", "The protected capture key is missing.")
	ErrRootKeyDenied  = certificateFailure("root_key_access_denied", "Access to the protected capture key was denied.")
	ErrRootKeyLocked  = certificateFailure("root_key_store_locked", "The capture key store is locked.")
	ErrRootKeyInvalid = certificateFailure("root_key_invalid", "The protected capture key is invalid.")
	ErrRootKeyStore   = certificateFailure("root_key_store_failed", "The operating system could not access the protected capture key.")
	errStateRead      = certificateFailure("certificate_state_read_failed", "The capture certificate state could not be read.")
	errStateWrite     = certificateFailure("certificate_state_write_failed", "The capture certificate state could not be saved.")
	errStateBusy      = certificateFailure("certificate_state_busy", "The capture certificate state is in use.")
	errStateInvalid   = certificateFailure("certificate_state_invalid", "The capture certificate state is invalid.")
	errGeneration     = certificateFailure("certificate_generation_mismatch", "The certificate generation and fingerprint do not match the capture certificate state.")
)

type certificateError struct {
	code    string
	message string
}

func (err *certificateError) Error() string     { return err.message }
func (err *certificateError) ErrorCode() string { return err.code }

func certificateFailure(code, message string) *certificateError {
	return &certificateError{code: code, message: message}
}

// RootKeyStore protects a 32-byte private scalar per certificate generation.
// Load copies the unsealed scalar into caller-owned memory. Implementations
// must not retain caller buffers and Delete must tolerate a missing entry.
type RootKeyBackend interface {
	Name() string
	Delete(generation string) error
}

type RootKeyStore interface {
	RootKeyBackend
	Store(generation string, scalar []byte) error
	Load(generation string, scalar []byte) error
}

// RootSigningKeyStore provides an OS-managed signing handle. Its private key
// remains inside the platform store throughout the certificate lifecycle.
type RootSigningKeyStore interface {
	RootKeyBackend
	CreateSigner(generation string) (crypto.Signer, error)
	OpenSigner(generation string) (crypto.Signer, error)
}

type CertificateIdentity struct {
	Generation     string    `json:"generation"`
	Fingerprint    string    `json:"fingerprint"`
	CertificatePEM string    `json:"certificatePem"`
	NotBefore      time.Time `json:"notBefore"`
	NotAfter       time.Time `json:"notAfter"`
}

type CertificateDiagnostic struct {
	Code       string `json:"code"`
	Message    string `json:"message"`
	Generation string `json:"generation,omitempty"`
}

type CertificateStatus struct {
	Active     *CertificateIdentity   `json:"active,omitempty"`
	Pending    *CertificateIdentity   `json:"pending,omitempty"`
	KeyStore   string                 `json:"keyStore"`
	Diagnostic *CertificateDiagnostic `json:"diagnostic,omitempty"`
}

type certificateState struct {
	Version    int                   `json:"version"`
	Active     *CertificateIdentity  `json:"active,omitempty"`
	Pending    *CertificateIdentity  `json:"pending,omitempty"`
	Preparing  *CertificateIdentity  `json:"preparing,omitempty"`
	Retired    []CertificateIdentity `json:"retired,omitempty"`
	Allocating string                `json:"allocating,omitempty"`
}

type CertificateAuthority struct {
	mu        sync.Mutex
	directory string
	keys      RootKeyBackend
	issuer    atomic.Pointer[ForceSniffCA]
}

func NewCertificateAuthority(directory string, keys RootKeyBackend) *CertificateAuthority {
	return &CertificateAuthority{directory: directory, keys: keys}
}

func (authority *CertificateAuthority) Status() (CertificateStatus, error) {
	return authority.transact(nil)
}

func (authority *CertificateAuthority) Prepare() (CertificateStatus, error) {
	return authority.transact(func(state *certificateState) error {
		if state.Pending != nil {
			_, err := authority.validateSigner(state.Pending)
			return err
		}
		if state.Preparing != nil {
			_, err := authority.validateSigner(state.Preparing)
			if err != nil {
				return err
			}
			return errStateWrite
		}
		if len(state.Retired) >= maxRetiredGenerations {
			return certificateFailure("certificate_cleanup_required", "Previous protected capture keys still require cleanup.")
		}
		return authority.prepare(state)
	})
}

func (authority *CertificateAuthority) Activate(generation, fingerprint string) (CertificateStatus, error) {
	return authority.transact(func(state *certificateState) error {
		if identityMatches(state.Active, generation, fingerprint) {
			_, err := authority.validateSigner(state.Active)
			return err
		}
		if !identityMatches(state.Pending, generation, fingerprint) {
			return errGeneration
		}
		root, err := authority.validateSigner(state.Pending)
		if err != nil {
			return err
		}
		if err := state.retire(state.Active); err != nil {
			return err
		}
		state.Active, state.Pending = state.Pending, nil
		if err := authority.save(state); err != nil {
			return err
		}
		authority.publish(state.Active, root)
		return nil
	})
}

func (authority *CertificateAuthority) Delete(generation, fingerprint string) (CertificateStatus, error) {
	return authority.transact(func(state *certificateState) error {
		for _, field := range []**CertificateIdentity{&state.Active, &state.Pending, &state.Preparing} {
			if !identityMatches(*field, generation, fingerprint) {
				continue
			}
			if err := state.retire(*field); err != nil {
				return err
			}
			*field = nil
			if err := authority.save(state); err != nil {
				return err
			}
			if state.Active == nil {
				authority.issuer.Store(nil)
			}
			return nil
		}
		for _, identity := range state.Retired {
			if identityMatches(&identity, generation, fingerprint) {
				return nil
			}
		}
		return errGeneration
	})
}

func (state *certificateState) retire(identity *CertificateIdentity) error {
	if identity == nil {
		return nil
	}
	if len(state.Retired) >= maxRetiredGenerations {
		return certificateFailure("certificate_cleanup_required", "Previous protected capture keys still require cleanup.")
	}
	state.Retired = append(state.Retired, *identity)
	return nil
}

func (authority *CertificateAuthority) transact(change func(*certificateState) error) (CertificateStatus, error) {
	authority.mu.Lock()
	defer authority.mu.Unlock()
	status := CertificateStatus{KeyStore: authority.keys.Name()}
	if err := os.MkdirAll(authority.directory, 0700); err != nil {
		return status, errStateWrite
	}
	err := withCertificateStateLock(filepath.Join(authority.directory, "authority.lock"), func() error {
		state, err := authority.read()
		if err != nil {
			authority.issuer.Store(nil)
			return err
		}
		var recovery *CertificateDiagnostic
		if state.Allocating != "" {
			recovery = authority.recoverAllocation(state)
		}
		if state.Preparing != nil {
			recovery = authority.recoverPreparation(state)
		}
		// A failed or uncommitted mutation leaves a usable generation available.
		previous := state.Active
		activeDiagnostic := authority.refreshIssuer(previous)
		if change != nil {
			if state.Allocating != "" {
				return certificateFailure(recovery.Code, recovery.Message)
			}
			if len(state.Retired) == maxRetiredGenerations {
				authority.cleanRetired(state)
			}
			if err := change(state); err != nil {
				return err
			}
			if state.Active != previous {
				activeDiagnostic = nil
			}
		}
		cleanup := authority.cleanRetired(state)
		status.Active = state.Active
		status.Pending = state.Pending
		if status.Pending == nil {
			status.Pending = state.Preparing
		}
		status.Diagnostic = activeDiagnostic
		if status.Diagnostic == nil && state.Pending != nil {
			if _, err := authority.validateSigner(state.Pending); err != nil {
				status.Diagnostic = certificateDiagnostic(state.Pending.Generation, err)
			}
		}
		if status.Diagnostic == nil {
			status.Diagnostic = recovery
		}
		if status.Diagnostic == nil {
			status.Diagnostic = cleanup
		}
		return nil
	})
	return status, err
}

func (authority *CertificateAuthority) prepare(state *certificateState) error {
	generationBytes := make([]byte, 16)
	if _, err := rand.Read(generationBytes); err != nil {
		return certificateFailure("certificate_generation_failed", "Could not allocate a capture certificate generation.")
	}
	generation := hex.EncodeToString(generationBytes)
	if store, ok := authority.keys.(RootSigningKeyStore); ok {
		// Reserve the generation before asking the OS to allocate a private
		// key. An interrupted create can then remove its abandoned handle.
		state.Allocating = generation
		if err := authority.save(state); err != nil {
			return err
		}
		signer, err := store.CreateSigner(generation)
		if err != nil {
			return safeKeyStoreError(err)
		}
		return authority.stageRoot(state, generation, signer, nil)
	}
	store, ok := authority.keys.(RootKeyStore)
	if !ok {
		return ErrRootKeyStore
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return certificateFailure("certificate_generation_failed", "Could not generate a capture root key.")
	}
	defer clearRootKey(key)
	scalar, err := key.Bytes()
	if err != nil {
		return ErrRootKeyInvalid
	}
	defer clear(scalar)
	return authority.stageRoot(state, generation, key, func() error {
		return store.Store(generation, scalar)
	})
}

func (authority *CertificateAuthority) stageRoot(state *certificateState, generation string, key crypto.Signer, persist func() error) error {
	root, err := makeCaptureRoot(key)
	if err != nil {
		return certificateFailure("certificate_generation_failed", "Could not create a capture root certificate.")
	}
	identity := &CertificateIdentity{
		Generation:     generation,
		Fingerprint:    certificateFingerprint(root),
		CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})),
		NotBefore:      root.NotBefore,
		NotAfter:       root.NotAfter,
	}
	// Save the public intent first so an interruption immediately after Store
	// can be recovered without searching unrelated protected keys.
	state.Preparing = identity
	state.Allocating = ""
	if err := authority.save(state); err != nil {
		return err
	}
	if persist != nil {
		if err := persist(); err != nil {
			return safeKeyStoreError(err)
		}
	}
	if _, err := authority.validateSigner(identity); err != nil {
		return err
	}
	state.Pending, state.Preparing = identity, nil
	return authority.save(state)
}

func (authority *CertificateAuthority) recoverAllocation(state *certificateState) *CertificateDiagnostic {
	generation := state.Allocating
	if err := authority.keys.Delete(generation); err != nil && !errors.Is(err, ErrRootKeyMissing) {
		return certificateDiagnostic(generation, safeKeyStoreError(err))
	}
	recovered := *state
	recovered.Allocating = ""
	if err := authority.save(&recovered); err != nil {
		return certificateDiagnostic(generation, err)
	}
	*state = recovered
	return nil
}

func (authority *CertificateAuthority) recoverPreparation(state *certificateState) *CertificateDiagnostic {
	identity := state.Preparing
	_, err := authority.validateSigner(identity)
	if err != nil && !errors.Is(err, ErrRootKeyMissing) {
		return certificateDiagnostic(identity.Generation, err)
	}
	recovered := *state
	recovered.Preparing = nil
	if err == nil {
		recovered.Pending = identity
	} else if err := authority.keys.Delete(identity.Generation); err != nil && !errors.Is(err, ErrRootKeyMissing) {
		return certificateDiagnostic(identity.Generation, safeKeyStoreError(err))
	}
	if err := authority.save(&recovered); err != nil {
		return certificateDiagnostic(identity.Generation, err)
	}
	*state = recovered
	return nil
}

func (authority *CertificateAuthority) cleanRetired(state *certificateState) *CertificateDiagnostic {
	var result *CertificateDiagnostic
	var remaining []CertificateIdentity
	for _, identity := range state.Retired {
		if err := authority.keys.Delete(identity.Generation); err != nil && !errors.Is(err, ErrRootKeyMissing) {
			remaining = append(remaining, identity)
			if result == nil {
				result = certificateDiagnostic(identity.Generation, safeKeyStoreError(err))
			}
		}
	}
	if len(remaining) != len(state.Retired) {
		state.Retired = remaining
		if err := authority.save(state); err != nil && result == nil {
			result = certificateDiagnostic("", err)
		}
	}
	return result
}

func (authority *CertificateAuthority) refreshIssuer(identity *CertificateIdentity) *CertificateDiagnostic {
	if identity == nil {
		authority.issuer.Store(nil)
		return nil
	}
	root, err := authority.validateSigner(identity)
	if err != nil {
		authority.issuer.Store(nil)
		return certificateDiagnostic(identity.Generation, err)
	}
	authority.publish(identity, root)
	return nil
}

func (authority *CertificateAuthority) publish(identity *CertificateIdentity, root *x509.Certificate) {
	current := authority.issuer.Load()
	if current != nil && bytes.Equal(current.rootCert.Raw, root.Raw) {
		return
	}
	generation := identity.Generation
	authority.issuer.Store(newForceSniffCA(root, func(use func(crypto.Signer) error) error {
		return authority.withSigner(generation, root, use)
	}))
}

func (authority *CertificateAuthority) validateSigner(identity *CertificateIdentity) (*x509.Certificate, error) {
	root, err := parseCaptureRoot(identity)
	if err != nil {
		return nil, err
	}
	if !certificateValidAt(root, time.Now()) {
		return nil, certificateFailure("certificate_expired", "The capture certificate is outside its validity period.")
	}
	err = authority.withSigner(identity.Generation, root, func(signer crypto.Signer) error {
		if _, isHardwareSigner := authority.keys.(RootSigningKeyStore); !isHardwareSigner {
			return nil
		}
		var challenge [sha256.Size]byte
		if _, err := rand.Read(challenge[:]); err != nil {
			return ErrRootKeyStore
		}
		signature, err := signer.Sign(rand.Reader, challenge[:], crypto.SHA256)
		if err != nil {
			return safeKeyStoreError(err)
		}
		if !ecdsa.VerifyASN1(root.PublicKey.(*ecdsa.PublicKey), challenge[:], signature) {
			return ErrRootKeyInvalid
		}
		return nil
	})
	return root, err
}

func (authority *CertificateAuthority) withSigner(generation string, root *x509.Certificate, use func(crypto.Signer) error) error {
	if store, ok := authority.keys.(RootSigningKeyStore); ok {
		signer, err := store.OpenSigner(generation)
		if err != nil {
			return safeKeyStoreError(err)
		}
		return withPairedSigner(root, signer, use)
	}
	store, ok := authority.keys.(RootKeyStore)
	if !ok {
		return ErrRootKeyStore
	}
	var scalar [rootKeyBytes]byte
	defer clear(scalar[:])
	if err := store.Load(generation, scalar[:]); err != nil {
		return safeKeyStoreError(err)
	}
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), scalar[:])
	if err != nil {
		return ErrRootKeyInvalid
	}
	defer clearRootKey(key)
	return withPairedSigner(root, key, use)
}

func withPairedSigner(root *x509.Certificate, signer crypto.Signer, use func(crypto.Signer) error) error {
	publicKey, ok := root.PublicKey.(*ecdsa.PublicKey)
	if !ok || signer == nil || !publicKey.Equal(signer.Public()) {
		return certificateFailure("root_key_mismatch", "The protected capture key does not match its root certificate.")
	}
	return use(signer)
}

func clearRootKey(key *ecdsa.PrivateKey) {
	clear(key.D.Bits())
	runtime.KeepAlive(key)
}

func makeCaptureRoot(key crypto.Signer) (*x509.Certificate, error) {
	serial, err := randomCertificateSerialNumber()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "ForceSniff Root CA", Organization: []string{"ForceSniff"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(5, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func parseCaptureRoot(identity *CertificateIdentity) (*x509.Certificate, error) {
	block, rest := pem.Decode([]byte(identity.CertificatePEM))
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errStateInvalid
	}
	if identity.CertificatePEM != string(pem.EncodeToMemory(block)) {
		return nil, errStateInvalid
	}
	root, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !root.IsCA || root.KeyUsage&x509.KeyUsageCertSign == 0 ||
		root.CheckSignatureFrom(root) != nil || certificateFingerprint(root) != identity.Fingerprint ||
		!root.NotBefore.Equal(identity.NotBefore) || !root.NotAfter.Equal(identity.NotAfter) {
		return nil, errStateInvalid
	}
	return root, nil
}

func certificateFingerprint(root *x509.Certificate) string {
	digest := sha256.Sum256(root.Raw)
	return hex.EncodeToString(digest[:])
}

func certificateDiagnostic(generation string, err error) *CertificateDiagnostic {
	var typed *certificateError
	if !errors.As(err, &typed) {
		typed = ErrRootKeyStore
	}
	return &CertificateDiagnostic{Code: typed.code, Message: typed.message, Generation: generation}
}

func safeKeyStoreError(err error) error {
	for _, known := range []*certificateError{ErrRootKeyMissing, ErrRootKeyDenied, ErrRootKeyLocked, ErrRootKeyInvalid} {
		if errors.Is(err, known) {
			return known
		}
	}
	return ErrRootKeyStore
}

func identityMatches(identity *CertificateIdentity, generation, fingerprint string) bool {
	return identity != nil && identity.Generation == generation && strings.EqualFold(identity.Fingerprint, fingerprint)
}

func (authority *CertificateAuthority) read() (*certificateState, error) {
	file, err := os.Open(filepath.Join(authority.directory, "authority.json"))
	if errors.Is(err, os.ErrNotExist) {
		return &certificateState{Version: 1}, nil
	}
	if err != nil {
		return nil, errStateRead
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxCertificateStateBytes {
		return nil, errStateInvalid
	}
	encoded, err := io.ReadAll(io.LimitReader(file, maxCertificateStateBytes+1))
	if err != nil {
		return nil, errStateRead
	}
	var state certificateState
	if len(encoded) > maxCertificateStateBytes || json.Unmarshal(encoded, &state) != nil || state.Version != 1 ||
		len(state.Retired) > maxRetiredGenerations || (state.Pending != nil && state.Preparing != nil) ||
		(state.Allocating != "" && (state.Preparing != nil || state.Pending != nil || !validGeneration(state.Allocating))) {
		return nil, errStateInvalid
	}
	seen := make(map[string]bool)
	if state.Allocating != "" {
		seen[state.Allocating] = true
	}
	identities := []*CertificateIdentity{state.Active, state.Pending, state.Preparing}
	for i := range state.Retired {
		identities = append(identities, &state.Retired[i])
	}
	for _, identity := range identities {
		if identity == nil {
			continue
		}
		if !validGeneration(identity.Generation) || seen[identity.Generation] {
			return nil, errStateInvalid
		}
		if _, err := parseCaptureRoot(identity); err != nil {
			return nil, err
		}
		seen[identity.Generation] = true
	}
	return &state, nil
}

func validGeneration(generation string) bool {
	decoded, err := hex.DecodeString(generation)
	return err == nil && len(decoded) == 16 && hex.EncodeToString(decoded) == generation
}

func (authority *CertificateAuthority) save(state *certificateState) error {
	encoded, err := json.Marshal(state)
	if err != nil || len(encoded) > maxCertificateStateBytes {
		return errStateWrite
	}
	if err := WriteCertificateStateFile(filepath.Join(authority.directory, "authority.json"), encoded); err != nil {
		return errStateWrite
	}
	return nil
}

// WriteCertificateStateFile atomically writes public metadata or protected
// ciphertext. Callers must never pass unprotected private key material.
func WriteCertificateStateFile(path string, encoded []byte) error {
	directory := filepath.Dir(path)
	file, err := os.CreateTemp(directory, "."+filepath.Base(path)+"-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(encoded)
	if err == nil {
		err = file.Sync()
	}
	err = errors.Join(err, file.Close())
	if err != nil {
		return err
	}
	return replaceCertificateStateFile(file.Name(), path)
}
