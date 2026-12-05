//go:build darwin || linux || freebsd || openbsd || netbsd || dragonfly

package mitm

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func withCertificateStateLock(path string, use func() error) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return errStateWrite
	}
	defer file.Close()
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) {
			return errStateBusy
		}
		return errStateWrite
	}
	return use()
}

func replaceCertificateStateFile(from, to string) error {
	if err := os.Rename(from, to); err != nil {
		return err
	}
	// A directory sync failure cannot roll back the committed rename.
	if directory, err := os.Open(filepath.Dir(to)); err == nil {
		_ = directory.Sync()
		_ = directory.Close()
	}
	return nil
}
