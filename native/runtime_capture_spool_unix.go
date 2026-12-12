//go:build !windows

package mitm

import "os"

func openPrivateCaptureSpool() (*os.File, error) {
	// CreateTemp opens with mode 0600. Unlink before the first byte is written.
	file, err := os.CreateTemp("", "forcesniff-capture-*")
	if err != nil {
		return nil, err
	}
	if err := os.Remove(file.Name()); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}
