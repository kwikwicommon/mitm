//go:build windows

package main

import (
	"encoding/binary"
	"fmt"
	"path/filepath"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlpapi                   = syscall.NewLazyDLL("iphlpapi.dll")
	procGetExtendedTcpTable    = iphlpapi.NewProc("GetExtendedTcpTable")
	kernel32                   = syscall.NewLazyDLL("kernel32.dll")
	procOpenProcess            = kernel32.NewProc("OpenProcess")
	procCloseHandle            = kernel32.NewProc("CloseHandle")
	procQueryFullProcessImageW = kernel32.NewProc("QueryFullProcessImageNameW")
)

const (
	afInet                  = 2
	tcpTableOwnerPidAll     = 5
	errorInsufficientBuffer = 122
	processQueryLimitedInfo = 0x1000
)

func lookupProcessName(port int) (string, error) {
	pid, err := pidForLocalTCPPort(port)
	if err != nil {
		return "", err
	}
	return processImageBaseName(pid)
}

func pidForLocalTCPPort(port int) (uint32, error) {
	var size uint32
	ret, _, _ := procGetExtendedTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, afInet, tcpTableOwnerPidAll, 0)
	if ret != 0 && ret != errorInsufficientBuffer {
		return 0, fmt.Errorf("GetExtendedTcpTable size failed: %d", ret)
	}
	if size == 0 {
		size = 64 * 1024
	}
	buffer := make([]byte, size)
	ret, _, _ = procGetExtendedTcpTable.Call(
		uintptr(unsafe.Pointer(&buffer[0])),
		uintptr(unsafe.Pointer(&size)),
		1,
		afInet,
		tcpTableOwnerPidAll,
		0,
	)
	if ret != 0 {
		return 0, fmt.Errorf("GetExtendedTcpTable failed: %d", ret)
	}
	if len(buffer) < 4 {
		return 0, fmt.Errorf("GetExtendedTcpTable returned an empty table")
	}
	count := binary.LittleEndian.Uint32(buffer[:4])
	const rowSize = 24
	self := uint32(windows.GetCurrentProcessId())
	for i := uint32(0); i < count; i++ {
		start := 4 + int(i)*rowSize
		if start+rowSize > len(buffer) {
			break
		}
		row := buffer[start : start+rowSize]
		localPort := ntohs(binary.LittleEndian.Uint32(row[8:12]))
		pid := binary.LittleEndian.Uint32(row[20:24])
		if localPort == port && pid != 0 && pid != self {
			return pid, nil
		}
	}
	return 0, fmt.Errorf("GetExtendedTcpTable found no process for tcp port %d", port)
}

func ntohs(value uint32) int {
	port := uint16(value)
	return int(port>>8 | port<<8)
}

func processImageBaseName(pid uint32) (string, error) {
	handle, _, err := procOpenProcess.Call(processQueryLimitedInfo, 0, uintptr(pid))
	if handle == 0 {
		return "", fmt.Errorf("OpenProcess %d: %v", pid, err)
	}
	defer procCloseHandle.Call(handle)
	buf := make([]uint16, 32768)
	size := uint32(len(buf))
	ret, _, callErr := procQueryFullProcessImageW.Call(
		handle,
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if ret == 0 {
		return "", fmt.Errorf("QueryFullProcessImageNameW %d: %v", pid, callErr)
	}
	path := syscall.UTF16ToString(buf[:size])
	return filepath.Base(path), nil
}
