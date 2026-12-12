//go:build darwin && (ios || !cgo)

package mitm

import "errors"

func lookupProcessName(int) (string, error) {
	return "", errors.New("process metadata unavailable")
}
