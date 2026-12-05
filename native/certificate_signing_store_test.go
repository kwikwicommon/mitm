package mitm

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"
)

type signingStoreFixture struct {
	keys      map[string]crypto.Signer
	interrupt bool
}

func (*signingStoreFixture) Name() string { return "fixture_signing_handles" }

func (store *signingStoreFixture) CreateSigner(generation string) (crypto.Signer, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	store.keys[generation] = key
	if store.interrupt {
		return nil, ErrRootKeyStore
	}
	return key, nil
}

func (store *signingStoreFixture) OpenSigner(generation string) (crypto.Signer, error) {
	key := store.keys[generation]
	if key == nil {
		return nil, ErrRootKeyMissing
	}
	return key, nil
}

func (store *signingStoreFixture) Delete(generation string) error {
	delete(store.keys, generation)
	return nil
}

func TestCaptureCertificateUsesDeviceSigningHandles(t *testing.T) {
	store := &signingStoreFixture{keys: make(map[string]crypto.Signer)}
	authority := NewCertificateAuthority(t.TempDir(), store)
	first := prepareTestCaptureRoot(t, authority)
	root := activateTestCaptureRoot(t, authority, first)
	leaf, err := authority.issuer.Load().GetCert("device.fixture")
	if err != nil {
		t.Fatal(err)
	}
	assertLeafRoot(t, leaf, "device.fixture", root)
	store.interrupt = true
	if _, err := authority.Prepare(); !errors.Is(err, ErrRootKeyStore) || len(store.keys) != 2 {
		t.Fatalf("fixture did not interrupt protected key allocation: %v", err)
	}
	reopened := NewCertificateAuthority(authority.directory, store)
	status, err := reopened.Status()
	if err != nil || status.Active == nil || status.Active.Generation != first.Generation ||
		status.Pending != nil || len(store.keys) != 1 {
		t.Fatalf("partial device-key allocation was not cleaned up: %+v %v", status, err)
	}
}
