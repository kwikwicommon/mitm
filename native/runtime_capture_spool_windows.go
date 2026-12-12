//go:build windows

package mitm

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func openPrivateCaptureSpool() (*os.File, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	name := filepath.Join(os.TempDir(), "forcesniff-capture-"+hex.EncodeToString(id[:]))
	path, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	// No sharing and no inherited handle. The kernel removes the encrypted
	// spool when its last handle closes, including after process termination.
	handle, err := windows.CreateFile(path, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.DELETE,
		0, nil, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_TEMPORARY|windows.FILE_FLAG_DELETE_ON_CLOSE, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(handle), name), nil
}
