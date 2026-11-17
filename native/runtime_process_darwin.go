//go:build darwin

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

func lookupProcessName(port int) (string, error) {
	if port <= 0 {
		return "", fmt.Errorf("invalid tcp port %d", port)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "lsof", "-nP", "-iTCP:"+strconv.Itoa(port), "-sTCP:ESTABLISHED", "-Fpc")
	output, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("lsof pid lookup failed: %w", err)
	}
	self := os.Getpid()
	var currentPID int
	var currentName string
	for _, line := range strings.Split(string(output), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		switch line[0] {
		case 'p':
			currentPID, _ = strconv.Atoi(line[1:])
			currentName = ""
		case 'c':
			currentName = line[1:]
			if currentPID > 0 && currentPID != self && currentName != "" {
				return currentName, nil
			}
		}
	}
	return "", fmt.Errorf("lsof found no process for tcp port %d", port)
}
