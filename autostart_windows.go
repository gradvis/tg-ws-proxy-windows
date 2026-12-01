//go:build windows

package main

import (
	"os"
	"strings"
	"syscall"
	"unsafe"
)

var (
	advapi32           = syscall.NewLazyDLL("advapi32.dll")
	procRegCreateKey   = advapi32.NewProc("RegCreateKeyExW")
	procRegOpenKey     = advapi32.NewProc("RegOpenKeyExW")
	procRegSetValue    = advapi32.NewProc("RegSetValueExW")
	procRegQueryValue  = advapi32.NewProc("RegQueryValueExW")
	procRegDeleteValue = advapi32.NewProc("RegDeleteValueW")
	procRegCloseKey    = advapi32.NewProc("RegCloseKey")
)

const (
	hkeyCurrentUser = 0x80000001
	keyQueryValue   = 0x0001
	keySetValue     = 0x0002
	regSZ           = 1
)

func autostartCommand() (string, error) {
	executable, err := os.Executable()
	if err != nil {
		return "", err
	}
	return `"` + executable + `"`, nil
}

func autostartEnabled() bool {
	keyPath, _ := syscall.UTF16PtrFromString(`Software\Microsoft\Windows\CurrentVersion\Run`)
	var key syscall.Handle
	result, _, _ := procRegOpenKey.Call(hkeyCurrentUser, uintptr(unsafe.Pointer(keyPath)), 0, keyQueryValue, uintptr(unsafe.Pointer(&key)))
	if result != 0 {
		return false
	}
	defer procRegCloseKey.Call(uintptr(key))
	name, _ := syscall.UTF16PtrFromString("TGWSProxy")
	buffer := make([]uint16, 1024)
	size := uint32(len(buffer) * 2)
	kind := uint32(0)
	result, _, _ = procRegQueryValue.Call(uintptr(key), uintptr(unsafe.Pointer(name)), 0, uintptr(unsafe.Pointer(&kind)), uintptr(unsafe.Pointer(&buffer[0])), uintptr(unsafe.Pointer(&size)))
	if result != 0 || kind != regSZ {
		return false
	}
	expected, err := autostartCommand()
	return err == nil && strings.TrimRight(syscall.UTF16ToString(buffer), "\x00") == expected
}

func setAutostart(enabled bool) error {
	keyPath, _ := syscall.UTF16PtrFromString(`Software\Microsoft\Windows\CurrentVersion\Run`)
	var key syscall.Handle
	result, _, _ := procRegCreateKey.Call(hkeyCurrentUser, uintptr(unsafe.Pointer(keyPath)), 0, 0, 0, keySetValue, 0, uintptr(unsafe.Pointer(&key)), 0)
	if result != 0 {
		return syscall.Errno(result)
	}
	defer procRegCloseKey.Call(uintptr(key))
	name, _ := syscall.UTF16PtrFromString("TGWSProxy")
	if !enabled {
		result, _, _ = procRegDeleteValue.Call(uintptr(key), uintptr(unsafe.Pointer(name)))
		if result == 2 {
			return nil
		}
		if result != 0 {
			return syscall.Errno(result)
		}
		return nil
	}
	command, err := autostartCommand()
	if err != nil {
		return err
	}
	value, err := syscall.UTF16FromString(command)
	if err != nil {
		return err
	}
	result, _, _ = procRegSetValue.Call(uintptr(key), uintptr(unsafe.Pointer(name)), 0, regSZ, uintptr(unsafe.Pointer(&value[0])), uintptr(len(value)*2))
	if result != 0 {
		return syscall.Errno(result)
	}
	return nil
}
