package mitm

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

func withCertificateStateLock(path string, use func() error) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return errStateWrite
	}
	defer file.Close()
	handle := windows.Handle(file.Fd())
	var offset windows.Overlapped
	if err := windows.LockFileEx(handle, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &offset); err != nil {
		if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return errStateBusy
		}
		return errStateWrite
	}
	defer windows.UnlockFileEx(handle, 0, 1, 0, &offset)
	return use()
}

func replaceCertificateStateFile(from, to string) error {
	source, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	destination, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(source, destination, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}
