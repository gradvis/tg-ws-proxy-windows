//go:build windows

package main

import (
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
	"unsafe"

	"github.com/gradvis/tg-ws-proxy-windows/internal/proxy"
)

func TestWindowsServiceLayouts(t *testing.T) {
	if size := unsafe.Sizeof(serviceStatusProcess{}); size != 36 {
		t.Fatalf("SERVICE_STATUS_PROCESS size = %d", size)
	}
	if size := unsafe.Sizeof(queryServiceConfig{}); size != 64 {
		t.Fatalf("QUERY_SERVICE_CONFIG size = %d", size)
	}
	if size := unsafe.Sizeof(shellExecuteInfo{}); size != 112 {
		t.Fatalf("SHELLEXECUTEINFO size = %d", size)
	}
}

func TestUTF16String(t *testing.T) {
	value := syscall.StringToUTF16("TG WS Proxy")
	if got := utf16String(&value[0]); got != "TG WS Proxy" {
		t.Fatalf("utf16String = %q", got)
	}
	if got := utf16String(nil); got != "" {
		t.Fatalf("utf16String(nil) = %q", got)
	}
}

func TestServiceDataRoundTrip(t *testing.T) {
	t.Setenv("ProgramData", t.TempDir())
	configPath, err := proxy.ConfigPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(configPath), 0o755); err != nil {
		t.Fatal(err)
	}
	want := proxy.Stats{Total: 3, Active: 1, WebSocket: 2, Cloudflare: 1, BytesUp: 100, BytesDown: 200}
	if err := writeServiceStats(want); err != nil {
		t.Fatal(err)
	}
	if err := writeServiceStats(want); err != nil {
		t.Fatal(err)
	}
	got, err := readServiceStats()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("stats = %+v, want %+v", got, want)
	}
	appendServiceLog("первая строка")
	lines, offset, err := readNewServiceLog(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 1 || offset == 0 {
		t.Fatalf("lines = %v, offset = %d", lines, offset)
	}
	appendServiceLog("вторая строка")
	lines, next, err := readNewServiceLog(offset)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 1 || next <= offset {
		t.Fatalf("new lines = %v, offset = %d", lines, next)
	}
}

func TestFilesEqual(t *testing.T) {
	directory := t.TempDir()
	first := filepath.Join(directory, "first.exe")
	second := filepath.Join(directory, "second.exe")
	if err := os.WriteFile(first, []byte("same"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(second, []byte("same"), 0o600); err != nil {
		t.Fatal(err)
	}
	equal, err := filesEqual(first, second)
	if err != nil || !equal {
		t.Fatalf("equal = %v, err = %v", equal, err)
	}
	if err := os.WriteFile(second, []byte("different"), 0o600); err != nil {
		t.Fatal(err)
	}
	equal, err = filesEqual(first, second)
	if err != nil || equal {
		t.Fatalf("equal = %v, err = %v", equal, err)
	}
}
