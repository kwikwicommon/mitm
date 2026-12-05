//go:build !darwin && !linux && !windows && !freebsd && !openbsd && !netbsd && !dragonfly

package mitm

import "os"

func withCertificateStateLock(_ string, _ func() error) error {
	return ErrRootKeyStore
}

func replaceCertificateStateFile(from, to string) error {
	return os.Rename(from, to)
}
