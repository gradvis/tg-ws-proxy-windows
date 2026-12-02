//go:build windows

package main

import (
	"context"
	"fmt"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/gradvis/tg-ws-proxy-windows/internal/proxy"
)

const (
	serviceAcceptStop      = 0x00000001
	serviceAcceptShutdown  = 0x00000004
	serviceControlShutdown = 0x00000005
	errorInvalidData       = 13
	errorGenericFailure    = 31
)

var (
	procStartServiceCtrlDispatcher = advapi32.NewProc("StartServiceCtrlDispatcherW")
	procRegisterServiceCtrlHandler = advapi32.NewProc("RegisterServiceCtrlHandlerExW")
	procSetServiceStatus           = advapi32.NewProc("SetServiceStatus")
	activeService                  *windowsServiceRunner
)

type serviceTableEntry struct {
	name     *uint16
	function uintptr
}

type windowsServiceRunner struct {
	handler  uintptr
	stop     chan struct{}
	stopOnce sync.Once
}

func runService() error {
	name, _ := syscall.UTF16PtrFromString(serviceName)
	table := []serviceTableEntry{
		{name: name, function: syscall.NewCallback(windowsServiceMain)},
		{},
	}
	result, _, err := procStartServiceCtrlDispatcher.Call(uintptr(unsafe.Pointer(&table[0])))
	if result == 0 {
		return fmt.Errorf("диспетчер службы: %w", err)
	}
	return nil
}

func windowsServiceMain(_ uint32, _ **uint16) uintptr {
	runner := &windowsServiceRunner{stop: make(chan struct{})}
	activeService = runner
	name, _ := syscall.UTF16PtrFromString(serviceName)
	handler, _, _ := procRegisterServiceCtrlHandler.Call(
		uintptr(unsafe.Pointer(name)),
		syscall.NewCallback(windowsServiceControl),
		0,
	)
	if handler == 0 {
		return 0
	}
	runner.handler = handler
	runner.setStatus(serviceStartPending, 0, 5000)

	cfg, err := proxy.LoadConfig()
	if err != nil {
		appendServiceLog("Ошибка настроек: " + err.Error())
		runner.setStatus(serviceStopped, errorInvalidData, 0)
		return 0
	}
	server := proxy.NewServer(cfg, appendServiceLog)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- server.Run(ctx) }()

	startupTicker := time.NewTicker(25 * time.Millisecond)
	startupTimeout := time.NewTimer(10 * time.Second)
	started := false
	for !started {
		select {
		case err := <-done:
			startupTicker.Stop()
			startupTimeout.Stop()
			if err != nil {
				appendServiceLog("Ошибка запуска: " + err.Error())
			}
			runner.setStatus(serviceStopped, errorGenericFailure, 0)
			return 0
		case <-startupTicker.C:
			started = server.Addr() != nil
		case <-startupTimeout.C:
			startupTicker.Stop()
			cancel()
			server.Close()
			<-done
			appendServiceLog("Таймаут запуска прокси")
			runner.setStatus(serviceStopped, errorGenericFailure, 0)
			return 0
		}
	}
	startupTicker.Stop()
	if !startupTimeout.Stop() {
		<-startupTimeout.C
	}
	runner.setStatus(serviceRunning, 0, 0)
	appendServiceLog("Служба запущена")
	_ = writeServiceStats(server.Stats())

	statsTicker := time.NewTicker(time.Second)
	defer statsTicker.Stop()
	for {
		select {
		case err := <-done:
			_ = writeServiceStats(proxy.Stats{})
			if err != nil {
				appendServiceLog("Ошибка прокси: " + err.Error())
				runner.setStatus(serviceStopped, errorGenericFailure, 0)
			} else {
				runner.setStatus(serviceStopped, 0, 0)
			}
			return 0
		case <-runner.stop:
			runner.setStatus(serviceStopPending, 0, 10000)
			cancel()
			server.Close()
			<-done
			_ = writeServiceStats(proxy.Stats{})
			appendServiceLog("Служба остановлена")
			runner.setStatus(serviceStopped, 0, 0)
			return 0
		case <-statsTicker.C:
			_ = writeServiceStats(server.Stats())
		}
	}
}

func windowsServiceControl(control, _, _, _ uintptr) uintptr {
	runner := activeService
	if runner == nil {
		return 0
	}
	switch uint32(control) {
	case serviceControlStop, serviceControlShutdown:
		runner.setStatus(serviceStopPending, 0, 10000)
		runner.stopOnce.Do(func() { close(runner.stop) })
	}
	return 0
}

func (runner *windowsServiceRunner) setStatus(state, exitCode, waitHint uint32) {
	status := serviceStatus{
		serviceType:   serviceWin32OwnProcess,
		currentState:  state,
		win32ExitCode: exitCode,
		waitHint:      waitHint,
	}
	if state == serviceRunning || state == serviceStopPending {
		status.controlsAccepted = serviceAcceptStop | serviceAcceptShutdown
	}
	if state == serviceStartPending || state == serviceStopPending {
		status.checkPoint = 1
	}
	procSetServiceStatus.Call(runner.handler, uintptr(unsafe.Pointer(&status)))
}
