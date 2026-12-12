//go:build !darwin || ios || !cgo

package mitm

func ProcessIDForPort(int) int { return 0 }
