//go:build !darwin && !windows

package main

import (
	"fmt"
	"runtime"
)

func lookupProcessName(port int) (string, error) {
	return "", fmt.Errorf("process lookup is not supported on %s", runtime.GOOS)
}
