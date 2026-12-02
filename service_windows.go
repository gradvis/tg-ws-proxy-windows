//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/gradvis/tg-ws-proxy-windows/internal/proxy"
)

const (
	serviceName        = "TGWSProxy"
	serviceDisplayName = "TG WS Proxy"

	scManagerConnect       = 0x0001
	scManagerCreateService = 0x0002
	serviceQueryConfig     = 0x0001
	serviceChangeConfig    = 0x0002
	serviceQueryStatus     = 0x0004
	serviceStart           = 0x0010
	serviceStop            = 0x0020
	serviceDelete          = 0x00010000
	serviceAllAccess       = 0x000f01ff

	serviceWin32OwnProcess = 0x00000010
	serviceAutoStart       = 0x00000002
	serviceErrorNormal     = 0x00000001
	serviceNoChange        = 0xffffffff

	serviceStopped           = 0x00000001
	serviceStartPending      = 0x00000002
	serviceStopPending       = 0x00000003
	serviceRunning           = 0x00000004
	serviceControlStop       = 0x00000001
	scStatusProcessInfo      = 0
	serviceConfigDescription = 1

	errorServiceDoesNotExist   = 1060
	errorServiceAlreadyRunning = 1056
	errorServiceNotActive      = 1062

	seeMaskNoCloseProcess   = 0x00000040
	seeMaskNoAsync          = 0x00000100
	infinite                = 0xffffffff
	moveFileReplaceExisting = 0x1
	moveFileWriteThrough    = 0x8
)

var (
	procOpenSCManager             = advapi32.NewProc("OpenSCManagerW")
	procCreateService             = advapi32.NewProc("CreateServiceW")
	procOpenService               = advapi32.NewProc("OpenServiceW")
	procCloseServiceHandle        = advapi32.NewProc("CloseServiceHandle")
	procStartService              = advapi32.NewProc("StartServiceW")
	procControlService            = advapi32.NewProc("ControlService")
	procDeleteService             = advapi32.NewProc("DeleteService")
	procQueryServiceStatusEx      = advapi32.NewProc("QueryServiceStatusEx")
	procQueryServiceConfig        = advapi32.NewProc("QueryServiceConfigW")
	procChangeServiceConfig       = advapi32.NewProc("ChangeServiceConfigW")
	procChangeServiceConfig2      = advapi32.NewProc("ChangeServiceConfig2W")
	procSetServiceSecurity        = advapi32.NewProc("SetServiceObjectSecurity")
	procConvertSecurityDescriptor = advapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procShellExecuteEx            = shell32.NewProc("ShellExecuteExW")
	procIsUserAnAdmin             = shell32.NewProc("IsUserAnAdmin")
	procWaitForSingleObject       = kernel32.NewProc("WaitForSingleObject")
	procGetExitCodeProcess        = kernel32.NewProc("GetExitCodeProcess")
	procMoveFileEx                = kernel32.NewProc("MoveFileExW")
	procLocalFree                 = kernel32.NewProc("LocalFree")
	serviceLogMu                  sync.Mutex
)

type serviceStatus struct {
	serviceType             uint32
	currentState            uint32
	controlsAccepted        uint32
	win32ExitCode           uint32
	serviceSpecificExitCode uint32
	checkPoint              uint32
	waitHint                uint32
}

type serviceStatusProcess struct {
	serviceStatus
	processID    uint32
	serviceFlags uint32
}

type queryServiceConfig struct {
	serviceType      uint32
	startType        uint32
	errorControl     uint32
	binaryPathName   *uint16
	loadOrderGroup   *uint16
	tagID            uint32
	dependencies     *uint16
	serviceStartName *uint16
	displayName      *uint16
}

type serviceDescription struct {
	description *uint16
}

type shellExecuteInfo struct {
	size          uint32
	mask          uint32
	window        syscall.Handle
	verb          *uint16
	file          *uint16
	parameters    *uint16
	directory     *uint16
	show          int32
	instance      uintptr
	idList        uintptr
	class         *uint16
	classKey      syscall.Handle
	hotKey        uint32
	iconOrMonitor syscall.Handle
	process       syscall.Handle
}

func ensureService() error {
	ready, running := serviceReady()
	if ready {
		if running {
			_ = setAutostart(false)
			return nil
		}
		if err := startService(); err == nil {
			_ = setAutostart(false)
			return nil
		}
	}
	var err error
	if isAdministrator() {
		err = installService()
	} else {
		err = runElevatedInstaller()
	}
	if err != nil {
		return err
	}
	_ = setAutostart(false)
	return nil
}

func serviceReady() (ready, running bool) {
	status, err := serviceState()
	if err != nil {
		return false, false
	}
	config, err := serviceConfiguration()
	if err != nil || config.startType != serviceAutoStart {
		return false, false
	}
	target, err := installedExecutable()
	if err != nil {
		return false, false
	}
	expected := `"` + target + `" --service`
	if utf16String(config.binaryPathName) != expected {
		return false, false
	}
	current, err := os.Executable()
	if err != nil {
		return false, false
	}
	if !samePath(current, target) {
		equal, err := filesEqual(current, target)
		if err != nil || !equal {
			return false, false
		}
	}
	return true, status.currentState == serviceRunning
}

func installService() error {
	cfg, err := proxy.LoadConfig()
	if err != nil {
		return fmt.Errorf("загрузка настроек: %w", err)
	}
	if err := proxy.SaveConfig(cfg); err != nil {
		return fmt.Errorf("сохранение общих настроек: %w", err)
	}
	target, err := installExecutable()
	if err != nil {
		return err
	}
	manager, err := openSCManager(scManagerConnect | scManagerCreateService)
	if err != nil {
		return err
	}
	defer procCloseServiceHandle.Call(manager)

	name, _ := syscall.UTF16PtrFromString(serviceName)
	display, _ := syscall.UTF16PtrFromString(serviceDisplayName)
	command, _ := syscall.UTF16PtrFromString(`"` + target + `" --service`)
	account, _ := syscall.UTF16PtrFromString(`NT AUTHORITY\LocalService`)
	emptyPassword, _ := syscall.UTF16PtrFromString("")
	service, _, callErr := procOpenService.Call(manager, uintptr(unsafe.Pointer(name)), serviceAllAccess)
	if service == 0 && errors.Is(callErr, syscall.Errno(errorServiceDoesNotExist)) {
		service, _, callErr = procCreateService.Call(
			manager,
			uintptr(unsafe.Pointer(name)),
			uintptr(unsafe.Pointer(display)),
			serviceAllAccess,
			serviceWin32OwnProcess,
			serviceAutoStart,
			serviceErrorNormal,
			uintptr(unsafe.Pointer(command)),
			0, 0, 0,
			uintptr(unsafe.Pointer(account)),
			uintptr(unsafe.Pointer(emptyPassword)),
		)
	}
	if service == 0 {
		return fmt.Errorf("создание службы: %w", callErr)
	}
	defer procCloseServiceHandle.Call(service)

	result, _, callErr := procChangeServiceConfig.Call(
		service,
		serviceNoChange,
		serviceAutoStart,
		serviceNoChange,
		uintptr(unsafe.Pointer(command)),
		0, 0, 0,
		uintptr(unsafe.Pointer(account)),
		uintptr(unsafe.Pointer(emptyPassword)),
		uintptr(unsafe.Pointer(display)),
	)
	if result == 0 {
		return fmt.Errorf("настройка автозапуска: %w", callErr)
	}
	descriptionText, _ := syscall.UTF16PtrFromString("Локальный MTProto-прокси Telegram через WebSocket")
	description := serviceDescription{description: descriptionText}
	procChangeServiceConfig2.Call(service, serviceConfigDescription, uintptr(unsafe.Pointer(&description)))
	if err := setServiceInteractiveAccess(service); err != nil {
		return err
	}
	if err := grantServiceDataAccess(); err != nil {
		return err
	}
	if err := startService(); err != nil {
		return err
	}
	appendServiceLog("Служба установлена с автоматическим запуском")
	return nil
}

func uninstallService() error {
	if err := stopService(); err != nil {
		return err
	}
	manager, err := openSCManager(scManagerConnect)
	if err != nil {
		return err
	}
	defer procCloseServiceHandle.Call(manager)
	name, _ := syscall.UTF16PtrFromString(serviceName)
	service, _, callErr := procOpenService.Call(manager, uintptr(unsafe.Pointer(name)), serviceDelete)
	if service == 0 {
		return fmt.Errorf("открытие службы: %w", callErr)
	}
	defer procCloseServiceHandle.Call(service)
	result, _, callErr := procDeleteService.Call(service)
	if result == 0 {
		return fmt.Errorf("удаление службы: %w", callErr)
	}
	return nil
}

func openSCManager(access uint32) (uintptr, error) {
	manager, _, err := procOpenSCManager.Call(0, 0, uintptr(access))
	if manager == 0 {
		return 0, fmt.Errorf("диспетчер служб: %w", err)
	}
	return manager, nil
}

func openService(access uint32) (uintptr, error) {
	manager, err := openSCManager(scManagerConnect)
	if err != nil {
		return 0, err
	}
	name, _ := syscall.UTF16PtrFromString(serviceName)
	service, _, callErr := procOpenService.Call(manager, uintptr(unsafe.Pointer(name)), uintptr(access))
	procCloseServiceHandle.Call(manager)
	if service == 0 {
		return 0, fmt.Errorf("служба %s: %w", serviceName, callErr)
	}
	return service, nil
}

func serviceState() (serviceStatusProcess, error) {
	service, err := openService(serviceQueryStatus)
	if err != nil {
		return serviceStatusProcess{}, err
	}
	defer procCloseServiceHandle.Call(service)
	return queryServiceStatus(service)
}

func queryServiceStatus(service uintptr) (serviceStatusProcess, error) {
	var status serviceStatusProcess
	var needed uint32
	result, _, err := procQueryServiceStatusEx.Call(service, scStatusProcessInfo, uintptr(unsafe.Pointer(&status)), unsafe.Sizeof(status), uintptr(unsafe.Pointer(&needed)))
	if result == 0 {
		return serviceStatusProcess{}, fmt.Errorf("состояние службы: %w", err)
	}
	return status, nil
}

func serviceConfiguration() (queryServiceConfig, error) {
	service, err := openService(serviceQueryConfig)
	if err != nil {
		return queryServiceConfig{}, err
	}
	defer procCloseServiceHandle.Call(service)
	var needed uint32
	procQueryServiceConfig.Call(service, 0, 0, uintptr(unsafe.Pointer(&needed)))
	buffer := make([]byte, needed)
	result, _, callErr := procQueryServiceConfig.Call(service, uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)), uintptr(unsafe.Pointer(&needed)))
	if result == 0 {
		return queryServiceConfig{}, fmt.Errorf("конфигурация службы: %w", callErr)
	}
	return *(*queryServiceConfig)(unsafe.Pointer(&buffer[0])), nil
}

func startService() error {
	service, err := openService(serviceStart | serviceQueryStatus)
	if err != nil {
		return err
	}
	defer procCloseServiceHandle.Call(service)
	result, _, callErr := procStartService.Call(service, 0, 0)
	if result == 0 && !errors.Is(callErr, syscall.Errno(errorServiceAlreadyRunning)) {
		return fmt.Errorf("запуск службы: %w", callErr)
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		status, err := queryServiceStatus(service)
		if err != nil {
			return err
		}
		switch status.currentState {
		case serviceRunning:
			return nil
		case serviceStopped:
			if status.win32ExitCode != 0 {
				return fmt.Errorf("служба остановилась с ошибкой %d", status.win32ExitCode)
			}
			if result != 0 {
				return fmt.Errorf("служба остановилась сразу после запуска")
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("таймаут запуска службы")
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func stopService() error {
	service, err := openService(serviceStop | serviceQueryStatus)
	if errors.Is(err, syscall.Errno(errorServiceDoesNotExist)) {
		return nil
	}
	if err != nil {
		return err
	}
	defer procCloseServiceHandle.Call(service)
	var status serviceStatus
	result, _, callErr := procControlService.Call(service, serviceControlStop, uintptr(unsafe.Pointer(&status)))
	if result == 0 && !errors.Is(callErr, syscall.Errno(errorServiceNotActive)) {
		return fmt.Errorf("остановка службы: %w", callErr)
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		current, err := queryServiceStatus(service)
		if err != nil {
			return err
		}
		if current.currentState == serviceStopped {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("таймаут остановки службы")
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func setServiceInteractiveAccess(service uintptr) error {
	sddl := `D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWRPWPDTLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)`
	value, _ := syscall.UTF16PtrFromString(sddl)
	var descriptor uintptr
	result, _, err := procConvertSecurityDescriptor.Call(uintptr(unsafe.Pointer(value)), 1, uintptr(unsafe.Pointer(&descriptor)), 0)
	if result == 0 {
		return fmt.Errorf("дескриптор безопасности службы: %w", err)
	}
	defer procLocalFree.Call(descriptor)
	result, _, err = procSetServiceSecurity.Call(service, 4, descriptor)
	if result == 0 {
		return fmt.Errorf("разрешения службы: %w", err)
	}
	return nil
}

func grantServiceDataAccess() error {
	configPath, err := proxy.ConfigPath()
	if err != nil {
		return err
	}
	directory := filepath.Dir(configPath)
	for _, sid := range []string{"S-1-5-4", "S-1-5-19"} {
		command := exec.Command("icacls.exe", directory, "/grant", "*"+sid+":(OI)(CI)M", "/T", "/C", "/Q")
		command.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
		if output, err := command.CombinedOutput(); err != nil {
			return fmt.Errorf("разрешения общих настроек: %w: %s", err, strings.TrimSpace(string(output)))
		}
	}
	return nil
}

func installedExecutable() (string, error) {
	directory := os.Getenv("ProgramFiles")
	if directory == "" {
		return "", fmt.Errorf("переменная ProgramFiles не задана")
	}
	return filepath.Join(directory, "TGWSProxy", "TGWSProxy.exe"), nil
}

func installExecutable() (string, error) {
	source, err := os.Executable()
	if err != nil {
		return "", err
	}
	target, err := installedExecutable()
	if err != nil {
		return "", err
	}
	if samePath(source, target) {
		return target, nil
	}
	equal, err := filesEqual(source, target)
	if err == nil && equal {
		return target, nil
	}
	if err := stopService(); err != nil {
		return "", err
	}
	if err := copyExecutable(source, target); err != nil {
		_ = startService()
		return "", err
	}
	return target, nil
}

func copyExecutable(source, target string) error {
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return fmt.Errorf("каталог установки: %w", err)
	}
	input, err := os.Open(source)
	if err != nil {
		return fmt.Errorf("исходный EXE: %w", err)
	}
	defer input.Close()
	output, err := os.CreateTemp(filepath.Dir(target), "TGWSProxy-*.exe")
	if err != nil {
		return fmt.Errorf("временный EXE: %w", err)
	}
	temporary := output.Name()
	defer os.Remove(temporary)
	_, copyErr := io.Copy(output, input)
	syncErr := output.Sync()
	closeErr := output.Close()
	if copyErr != nil {
		return fmt.Errorf("копирование EXE: %w", copyErr)
	}
	if syncErr != nil {
		return fmt.Errorf("запись EXE: %w", syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("закрытие EXE: %w", closeErr)
	}
	if err := replaceFile(temporary, target); err != nil {
		return fmt.Errorf("установка EXE: %w", err)
	}
	return nil
}

func replaceFile(source, target string) error {
	sourcePtr, _ := syscall.UTF16PtrFromString(source)
	targetPtr, _ := syscall.UTF16PtrFromString(target)
	result, _, err := procMoveFileEx.Call(uintptr(unsafe.Pointer(sourcePtr)), uintptr(unsafe.Pointer(targetPtr)), moveFileReplaceExisting|moveFileWriteThrough)
	if result == 0 {
		return err
	}
	return nil
}

func filesEqual(first, second string) (bool, error) {
	firstHash, err := fileHash(first)
	if err != nil {
		return false, err
	}
	secondHash, err := fileHash(second)
	if err != nil {
		return false, err
	}
	return firstHash == secondHash, nil
}

func fileHash(path string) ([sha256.Size]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return [sha256.Size]byte{}, err
	}
	var result [sha256.Size]byte
	copy(result[:], hash.Sum(nil))
	return result, nil
}

func samePath(first, second string) bool {
	return strings.EqualFold(filepath.Clean(first), filepath.Clean(second))
}

func utf16String(value *uint16) string {
	if value == nil {
		return ""
	}
	length := 0
	for *(*uint16)(unsafe.Add(unsafe.Pointer(value), uintptr(length)*2)) != 0 {
		length++
	}
	return syscall.UTF16ToString(unsafe.Slice(value, length))
}

func isAdministrator() bool {
	result, _, _ := procIsUserAnAdmin.Call()
	return result != 0
}

func runElevatedInstaller() error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	verb, _ := syscall.UTF16PtrFromString("runas")
	file, _ := syscall.UTF16PtrFromString(executable)
	parameters, _ := syscall.UTF16PtrFromString("--install-service")
	info := shellExecuteInfo{
		mask: seeMaskNoCloseProcess | seeMaskNoAsync,
		verb: verb, file: file, parameters: parameters,
	}
	info.size = uint32(unsafe.Sizeof(info))
	result, _, callErr := procShellExecuteEx.Call(uintptr(unsafe.Pointer(&info)))
	if result == 0 {
		return fmt.Errorf("повышение прав для установки службы: %w", callErr)
	}
	if info.process == 0 {
		return fmt.Errorf("не удалось получить процесс установки")
	}
	defer procCloseHandle.Call(uintptr(info.process))
	procWaitForSingleObject.Call(uintptr(info.process), infinite)
	var exitCode uint32
	result, _, callErr = procGetExitCodeProcess.Call(uintptr(info.process), uintptr(unsafe.Pointer(&exitCode)))
	if result == 0 {
		return fmt.Errorf("результат установки: %w", callErr)
	}
	if exitCode != 0 {
		return fmt.Errorf("установщик службы завершился с кодом %d; подробности в service.log", exitCode)
	}
	return nil
}

func serviceDataFile(name string) (string, error) {
	configPath, err := proxy.ConfigPath()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(configPath), name), nil
}

func writeServiceStats(stats proxy.Stats) error {
	path, err := serviceDataFile("stats.json")
	if err != nil {
		return err
	}
	data, err := json.Marshal(stats)
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), "stats-*.json")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if _, err := temporary.Write(data); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return replaceFile(temporaryPath, path)
}

func readServiceStats() (proxy.Stats, error) {
	path, err := serviceDataFile("stats.json")
	if err != nil {
		return proxy.Stats{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return proxy.Stats{}, err
	}
	var stats proxy.Stats
	if err := json.Unmarshal(data, &stats); err != nil {
		return proxy.Stats{}, err
	}
	return stats, nil
}

func appendServiceLog(message string) {
	serviceLogMu.Lock()
	defer serviceLogMu.Unlock()
	path, err := serviceDataFile("service.log")
	if err != nil {
		return
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	if info, err := file.Stat(); err == nil && info.Size() > 512*1024 {
		file.Close()
		_ = os.Truncate(path, 0)
		file, err = os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return
		}
	}
	_, _ = fmt.Fprintf(file, "%s  %s\n", time.Now().Format("2006-01-02 15:04:05"), message)
	_ = file.Close()
}

func readNewServiceLog(offset int64) ([]string, int64, error) {
	path, err := serviceDataFile("service.log")
	if err != nil {
		return nil, offset, err
	}
	file, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil, offset, nil
	}
	if err != nil {
		return nil, offset, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, offset, err
	}
	size := info.Size()
	if size == offset {
		return nil, offset, nil
	}
	if size < offset {
		offset = 0
	}
	skipPartial := false
	if size-offset > 64*1024 {
		offset = size - 64*1024
		skipPartial = true
	}
	if _, err := file.Seek(offset, io.SeekStart); err != nil {
		return nil, offset, err
	}
	data, err := io.ReadAll(file)
	if err != nil {
		return nil, offset, err
	}
	if skipPartial {
		if newline := strings.IndexByte(string(data), '\n'); newline >= 0 {
			data = data[newline+1:]
		} else {
			data = nil
		}
	}
	text := strings.ReplaceAll(string(data), "\r", "")
	var lines []string
	for _, line := range strings.Split(text, "\n") {
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines, size, nil
}
