//go:build windows

package main

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/gradvis/tg-ws-proxy-windows/internal/proxy"
)

const (
	wsChild            = 0x40000000
	wsVisible          = 0x10000000
	wsTabStop          = 0x00010000
	wsVScroll          = 0x00200000
	wsOverlappedWindow = 0x00cf0000
	wsThickFrame       = 0x00040000
	wsMaximizeBox      = 0x00010000
	wsExClientEdge     = 0x00000200

	esAutoHScroll  = 0x0080
	esMultiline    = 0x0004
	esReadOnly     = 0x0800
	bsPushButton   = 0x0000
	bsAutoCheckbox = 0x0003

	swShow          = 5
	wmDestroy       = 0x0002
	wmClose         = 0x0010
	wmSetFont       = 0x0030
	wmCommand       = 0x0111
	wmTimer         = 0x0113
	wmGetText       = 0x000d
	wmGetTextLength = 0x000e
	bmGetCheck      = 0x00f0
	bmSetCheck      = 0x00f1
	enChange        = 0x0300

	colorWindow    = 5
	idcArrow       = 32512
	idiApplication = 32512

	mbOK    = 0x00000000
	mbError = 0x00000010
)

const (
	controlHost = 100 + iota
	controlPort
	controlSecret
	controlCloudflare
	controlH2Media
	controlFakeTLS
	controlAutostart
	controlStart
	controlStop
	controlTelegram
	controlCopy
	controlRegenerate
	controlLink
	controlStatus
	controlStats
	controlLog
)

var (
	user32   = syscall.NewLazyDLL("user32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")
	gdi32    = syscall.NewLazyDLL("gdi32.dll")

	procRegisterClassEx  = user32.NewProc("RegisterClassExW")
	procCreateWindowEx   = user32.NewProc("CreateWindowExW")
	procDefWindowProc    = user32.NewProc("DefWindowProcW")
	procShowWindow       = user32.NewProc("ShowWindow")
	procUpdateWindow     = user32.NewProc("UpdateWindow")
	procGetMessage       = user32.NewProc("GetMessageW")
	procTranslateMessage = user32.NewProc("TranslateMessage")
	procDispatchMessage  = user32.NewProc("DispatchMessageW")
	procPostQuitMessage  = user32.NewProc("PostQuitMessage")
	procDestroyWindow    = user32.NewProc("DestroyWindow")
	procPostMessage      = user32.NewProc("PostMessageW")
	procSetWindowText    = user32.NewProc("SetWindowTextW")
	procGetWindowText    = user32.NewProc("GetWindowTextW")
	procSendMessage      = user32.NewProc("SendMessageW")
	procEnableWindow     = user32.NewProc("EnableWindow")
	procSetTimer         = user32.NewProc("SetTimer")
	procKillTimer        = user32.NewProc("KillTimer")
	procLoadIcon         = user32.NewProc("LoadIconW")
	procLoadCursor       = user32.NewProc("LoadCursorW")
	procMessageBox       = user32.NewProc("MessageBoxW")
	procFindWindow       = user32.NewProc("FindWindowW")
	procGetSystemMetrics = user32.NewProc("GetSystemMetrics")
	procOpenClipboard    = user32.NewProc("OpenClipboard")
	procEmptyClipboard   = user32.NewProc("EmptyClipboard")
	procSetClipboardData = user32.NewProc("SetClipboardData")
	procCloseClipboard   = user32.NewProc("CloseClipboard")
	procGetModuleHandle  = kernel32.NewProc("GetModuleHandleW")
	procCreateMutex      = kernel32.NewProc("CreateMutexW")
	procCloseHandle      = kernel32.NewProc("CloseHandle")
	procGlobalAlloc      = kernel32.NewProc("GlobalAlloc")
	procGlobalFree       = kernel32.NewProc("GlobalFree")
	procGlobalLock       = kernel32.NewProc("GlobalLock")
	procGlobalUnlock     = kernel32.NewProc("GlobalUnlock")
	procMoveMemory       = kernel32.NewProc("RtlMoveMemory")
	procShellExecute     = shell32.NewProc("ShellExecuteW")
	procGetStockObject   = gdi32.NewProc("GetStockObject")
	procCreateFont       = gdi32.NewProc("CreateFontW")
	procDeleteObject     = gdi32.NewProc("DeleteObject")
)

type wndClassEx struct {
	size        uint32
	style       uint32
	wndProc     uintptr
	classExtra  int32
	windowExtra int32
	instance    syscall.Handle
	icon        syscall.Handle
	cursor      syscall.Handle
	background  syscall.Handle
	menuName    *uint16
	className   *uint16
	iconSmall   syscall.Handle
}

type point struct {
	x int32
	y int32
}

type message struct {
	window  syscall.Handle
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	point   point
	private uint32
}

type application struct {
	window   syscall.Handle
	icon     syscall.Handle
	font     syscall.Handle
	cfg      proxy.Config
	controls map[int]syscall.Handle
	logs     chan string
	logLines []string

	running    bool
	serviceErr error
	logOffset  int64
}

var currentApp *application

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "--service":
			if err := runService(); err != nil {
				appendServiceLog("Ошибка службы: " + err.Error())
				os.Exit(1)
			}
			return
		case "--install-service":
			if err := installService(); err != nil {
				appendServiceLog("Ошибка установки: " + err.Error())
				os.Exit(1)
			}
			return
		case "--uninstall-service":
			if err := uninstallService(); err != nil {
				showMessage(0, err.Error(), "TG WS Proxy", mbOK|mbError)
				os.Exit(1)
			}
			return
		}
	}
	if err := ensureService(); err != nil {
		showMessage(0, "Не удалось установить и запустить службу Windows:\n\n"+err.Error(), "TG WS Proxy", mbOK|mbError)
		return
	}
	runtime.LockOSThread()
	name, _ := syscall.UTF16PtrFromString(`Local\TGWSProxyWindowsSingleInstance`)
	mutex, _, callErr := procCreateMutex.Call(0, 1, uintptr(unsafe.Pointer(name)))
	if mutex == 0 {
		return
	}
	defer procCloseHandle.Call(mutex)
	if callErr == syscall.Errno(183) {
		className, _ := syscall.UTF16PtrFromString("TGWSProxyWindow")
		window, _, _ := procFindWindow.Call(uintptr(unsafe.Pointer(className)), 0)
		if window == 0 {
			window = 0xffff
		}
		procPostMessage.Call(window, wmAppShow, 0, 0)
		return
	}
	cfg, err := proxy.LoadConfig()
	if err != nil {
		cfg, err = proxy.DefaultConfig()
		if err != nil {
			showMessage(0, err.Error(), "Ошибка", mbOK|mbError)
			return
		}
	}
	app := &application{cfg: cfg, controls: make(map[int]syscall.Handle), logs: make(chan string, 256)}
	currentApp = app
	if err := app.run(); err != nil {
		showMessage(0, err.Error(), "TG WS Proxy", mbOK|mbError)
	}
}

func (app *application) run() error {
	instance, _, _ := procGetModuleHandle.Call(0)
	className, _ := syscall.UTF16PtrFromString("TGWSProxyWindow")
	icon, _, _ := procLoadIcon.Call(instance, 1)
	if icon == 0 {
		icon, _, _ = procLoadIcon.Call(0, idiApplication)
	}
	app.icon = syscall.Handle(icon)
	cursor, _, _ := procLoadCursor.Call(0, idcArrow)
	class := wndClassEx{
		style: 3, wndProc: syscall.NewCallback(windowProc), instance: syscall.Handle(instance),
		icon: syscall.Handle(icon), cursor: syscall.Handle(cursor), background: colorWindow + 1,
		className: className, iconSmall: syscall.Handle(icon),
	}
	class.size = uint32(unsafe.Sizeof(class))
	if result, _, _ := procRegisterClassEx.Call(uintptr(unsafe.Pointer(&class))); result == 0 {
		return fmt.Errorf("не удалось зарегистрировать окно")
	}
	title, _ := syscall.UTF16PtrFromString("TG WS Proxy для Windows")
	screenWidth, _, _ := procGetSystemMetrics.Call(0)
	screenHeight, _, _ := procGetSystemMetrics.Call(1)
	x := (int(screenWidth) - 580) / 2
	y := (int(screenHeight) - 690) / 2
	if x < 0 {
		x = 0
	}
	if y < 0 {
		y = 0
	}
	window, _, _ := procCreateWindowEx.Call(0, uintptr(unsafe.Pointer(className)), uintptr(unsafe.Pointer(title)),
		wsOverlappedWindow&^wsThickFrame&^wsMaximizeBox, uintptr(x), uintptr(y),
		580, 690, 0, 0, instance, 0)
	app.window = syscall.Handle(window)
	if app.window == 0 {
		return fmt.Errorf("не удалось создать окно")
	}
	app.buildControls()
	if !app.addTray() {
		return fmt.Errorf("не удалось добавить значок в системный трей")
	}
	defer app.removeTray()
	procSetTimer.Call(uintptr(app.window), 1, 1000, 0)
	app.refreshServiceState()
	var msg message
	for {
		result, _, _ := procGetMessage.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(result) <= 0 {
			break
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		procDispatchMessage.Call(uintptr(unsafe.Pointer(&msg)))
	}
	procKillTimer.Call(uintptr(app.window), 1)
	if app.font != 0 {
		procDeleteObject.Call(uintptr(app.font))
	}
	return nil
}

func (app *application) buildControls() {
	app.addLabel("Локальный MTProto-прокси для Telegram", 20, 18, 520, 26, true)
	app.controls[controlStatus] = app.addControl("STATIC", "Состояние: остановлен", 20, 52, 520, 22, 0)
	app.addLabel("Адрес", 20, 91, 75, 22, false)
	app.controls[controlHost] = app.addEdit(controlHost, app.cfg.Host, 100, 87, 220, 25, 0)
	app.addLabel("Порт", 350, 91, 55, 22, false)
	app.controls[controlPort] = app.addEdit(controlPort, strconv.Itoa(app.cfg.Port), 420, 87, 110, 25, 0)
	app.addLabel("Секрет", 20, 128, 75, 22, false)
	app.controls[controlSecret] = app.addEdit(controlSecret, app.cfg.Secret, 100, 124, 320, 25, 0)
	app.controls[controlRegenerate] = app.addButton("Новый", controlRegenerate, 435, 120, 95, 30, bsPushButton)
	app.controls[controlCloudflare] = app.addButton("Использовать Cloudflare", controlCloudflare, 20, 164, 250, 26, bsAutoCheckbox)
	app.controls[controlAutostart] = app.addButton("Служба Windows: автозапуск", controlAutostart, 290, 164, 240, 26, bsAutoCheckbox)
	app.setChecked(controlCloudflare, app.cfg.Cloudflare)
	app.controls[controlH2Media] = app.addButton("HTTP/2 для медиа", controlH2Media, 20, 196, 250, 26, bsAutoCheckbox)
	app.setChecked(controlH2Media, app.cfg.H2Media)
	app.addLabel("Fake TLS", 290, 201, 80, 22, false)
	app.controls[controlFakeTLS] = app.addEdit(controlFakeTLS, app.cfg.FakeTLSDomain, 380, 196, 150, 25, 0)
	app.setChecked(controlAutostart, true)
	procEnableWindow.Call(uintptr(app.controls[controlAutostart]), 0)
	app.controls[controlStart] = app.addButton("Подключить", controlStart, 20, 247, 120, 36, bsPushButton)
	app.controls[controlStop] = app.addButton("Остановить", controlStop, 150, 247, 120, 36, bsPushButton)
	app.controls[controlTelegram] = app.addButton("Telegram", controlTelegram, 280, 247, 120, 36, bsPushButton)
	app.controls[controlCopy] = app.addButton("Копировать", controlCopy, 410, 247, 120, 36, bsPushButton)
	app.addLabel("Ссылка для подключения", 20, 303, 510, 22, false)
	app.controls[controlLink] = app.addEdit(controlLink, "", 20, 330, 510, 50, esMultiline|esReadOnly)
	app.controls[controlStats] = app.addControl("STATIC", "Соединений: 0", 20, 394, 510, 44, 0)
	app.addLabel("Журнал", 20, 450, 510, 20, false)
	app.controls[controlLog] = app.addEdit(controlLog, "", 20, 475, 510, 140, esMultiline|esReadOnly|wsVScroll)
	app.updateLink()
	app.updateControls()
}

func (app *application) addLabel(text string, x, y, width, height int, title bool) syscall.Handle {
	control := app.addControl("STATIC", text, x, y, width, height, 0)
	if title {
		face, _ := syscall.UTF16PtrFromString("Segoe UI")
		font, _, _ := procCreateFont.Call(^uintptr(19), 0, 0, 0, 600, 0, 0, 0, 1, 0, 0, 5, 0, uintptr(unsafe.Pointer(face)))
		app.font = syscall.Handle(font)
		procSendMessage.Call(uintptr(control), wmSetFont, font, 1)
	}
	return control
}

func (app *application) addControl(class, text string, x, y, width, height int, style uintptr) syscall.Handle {
	classPtr, _ := syscall.UTF16PtrFromString(class)
	textPtr, _ := syscall.UTF16PtrFromString(text)
	instance, _, _ := procGetModuleHandle.Call(0)
	handle, _, _ := procCreateWindowEx.Call(0, uintptr(unsafe.Pointer(classPtr)), uintptr(unsafe.Pointer(textPtr)),
		wsChild|wsVisible|style, uintptr(x), uintptr(y), uintptr(width), uintptr(height), uintptr(app.window), 0, instance, 0)
	font, _, _ := procGetStockObject.Call(17)
	procSendMessage.Call(handle, wmSetFont, font, 1)
	return syscall.Handle(handle)
}

func (app *application) addEdit(id int, text string, x, y, width, height int, style uintptr) syscall.Handle {
	return app.addControlEx(id, "EDIT", text, x, y, width, height, wsExClientEdge, style|esAutoHScroll|wsTabStop)
}

func (app *application) addControlEx(id int, class, text string, x, y, width, height int, exStyle, style uintptr) syscall.Handle {
	classPtr, _ := syscall.UTF16PtrFromString(class)
	textPtr, _ := syscall.UTF16PtrFromString(text)
	instance, _, _ := procGetModuleHandle.Call(0)
	handle, _, _ := procCreateWindowEx.Call(exStyle, uintptr(unsafe.Pointer(classPtr)), uintptr(unsafe.Pointer(textPtr)),
		wsChild|wsVisible|style, uintptr(x), uintptr(y), uintptr(width), uintptr(height), uintptr(app.window), uintptr(id), instance, 0)
	font, _, _ := procGetStockObject.Call(17)
	procSendMessage.Call(handle, wmSetFont, font, 1)
	return syscall.Handle(handle)
}

func (app *application) addButton(text string, id, x, y, width, height int, style uintptr) syscall.Handle {
	classPtr, _ := syscall.UTF16PtrFromString("BUTTON")
	textPtr, _ := syscall.UTF16PtrFromString(text)
	instance, _, _ := procGetModuleHandle.Call(0)
	handle, _, _ := procCreateWindowEx.Call(0, uintptr(unsafe.Pointer(classPtr)), uintptr(unsafe.Pointer(textPtr)),
		wsChild|wsVisible|wsTabStop|style, uintptr(x), uintptr(y), uintptr(width), uintptr(height), uintptr(app.window), uintptr(id), instance, 0)
	font, _, _ := procGetStockObject.Call(17)
	procSendMessage.Call(handle, wmSetFont, font, 1)
	return syscall.Handle(handle)
}

func windowProc(window syscall.Handle, msg uint32, wParam, lParam uintptr) uintptr {
	app := currentApp
	if app != nil {
		switch msg {
		case wmCommand:
			id := int(wParam & 0xffff)
			code := uint32(wParam >> 16)
			if code == enChange && (id == controlHost || id == controlPort || id == controlSecret || id == controlFakeTLS) {
				app.updateLink()
			}
			switch id {
			case controlStart:
				app.start()
			case controlStop:
				app.stop()
			case controlTelegram:
				app.openTelegram()
			case controlCopy:
				app.copyLink()
			case controlRegenerate:
				app.regenerateSecret()
			case trayOpen:
				app.showWindow()
			case trayExit:
				app.exit()
			}
			return 0
		case wmTimer:
			app.poll()
			return 0
		case wmAppTray:
			app.trayEvent(lParam)
			return 0
		case wmAppShow:
			app.showWindow()
			return 0
		case wmClose:
			app.hideWindow()
			return 0
		case wmDestroy:
			procPostQuitMessage.Call(0)
			return 0
		}
	}
	result, _, _ := procDefWindowProc.Call(uintptr(window), uintptr(msg), wParam, lParam)
	return result
}

func (app *application) start() {
	if app.running {
		return
	}
	cfg, err := app.configFromControls()
	if err != nil || cfg.Port == 0 {
		if err == nil {
			err = fmt.Errorf("порт должен быть от 1 до 65535")
		}
		showMessage(app.window, err.Error(), "Проверьте настройки", mbOK|mbError)
		return
	}
	if err := proxy.SaveConfig(cfg); err != nil {
		showMessage(app.window, err.Error(), "Не удалось сохранить настройки", mbOK|mbError)
		return
	}
	if err := startService(); err != nil {
		showMessage(app.window, err.Error(), "Не удалось запустить службу", mbOK|mbError)
		return
	}
	app.cfg = cfg
	app.updateLink()
	app.refreshServiceState()
}

func (app *application) stop() {
	if err := stopService(); err != nil {
		showMessage(app.window, err.Error(), "Не удалось остановить службу", mbOK|mbError)
	}
	app.refreshServiceState()
}

func (app *application) refreshServiceState() {
	status, err := serviceState()
	app.serviceErr = err
	app.running = err == nil && status.currentState == serviceRunning
	app.updateControls()
}

func (app *application) configFromControls() (proxy.Config, error) {
	port, err := strconv.Atoi(strings.TrimSpace(app.text(controlPort)))
	if err != nil {
		return proxy.Config{}, fmt.Errorf("порт должен быть числом")
	}
	cfg := proxy.Config{
		Host: strings.TrimSpace(app.text(controlHost)), Port: port,
		Secret: strings.TrimSpace(app.text(controlSecret)), Cloudflare: app.checked(controlCloudflare),
		H2Media: app.checked(controlH2Media), FakeTLSDomain: strings.TrimSpace(app.text(controlFakeTLS)),
	}
	if err := cfg.Validate(); err != nil {
		return proxy.Config{}, fmt.Errorf("неверные настройки: %w", err)
	}
	return cfg, nil
}

func (app *application) updateControls() {
	for _, id := range []int{controlHost, controlPort, controlSecret, controlCloudflare, controlH2Media, controlFakeTLS, controlStart, controlRegenerate} {
		procEnableWindow.Call(uintptr(app.controls[id]), booluintptr(!app.running))
	}
	procEnableWindow.Call(uintptr(app.controls[controlStop]), booluintptr(app.running))
	status := "Служба остановлена · автозапуск включён"
	if app.running {
		status = "Служба работает · автозапуск включён"
	}
	if app.serviceErr != nil {
		status = "Служба: состояние недоступно"
	}
	app.setText(controlStatus, status)
}

func (app *application) updateLink() {
	cfg, err := app.configFromControls()
	if err == nil {
		app.setText(controlLink, cfg.ProxyLink())
	}
}

func (app *application) regenerateSecret() {
	if app.running {
		return
	}
	secret, err := proxy.GenerateSecret()
	if err != nil {
		app.log(err.Error())
		return
	}
	app.setText(controlSecret, secret)
	app.updateLink()
}

func (app *application) openTelegram() {
	cfg, err := app.configFromControls()
	if err != nil {
		return
	}
	operation, _ := syscall.UTF16PtrFromString("open")
	link, _ := syscall.UTF16PtrFromString(cfg.ProxyLink())
	result, _, _ := procShellExecute.Call(uintptr(app.window), uintptr(unsafe.Pointer(operation)), uintptr(unsafe.Pointer(link)), 0, 0, swShow)
	if result <= 32 {
		app.log("Не удалось открыть Telegram; скопируйте ссылку вручную")
	}
}

func (app *application) copyLink() {
	text := app.text(controlLink)
	if text == "" {
		return
	}
	utf16, _ := syscall.UTF16FromString(text)
	procOpenClipboard.Call(uintptr(app.window))
	defer procCloseClipboard.Call()
	if result, _, _ := procEmptyClipboard.Call(); result == 0 {
		return
	}
	memory, _, _ := procGlobalAlloc.Call(0x0002, uintptr(len(utf16)*2))
	if memory == 0 {
		return
	}
	destination, _, _ := procGlobalLock.Call(memory)
	if destination == 0 {
		procGlobalFree.Call(memory)
		return
	}
	procMoveMemory.Call(destination, uintptr(unsafe.Pointer(&utf16[0])), uintptr(len(utf16)*2))
	procGlobalUnlock.Call(memory)
	if result, _, _ := procSetClipboardData.Call(13, memory); result == 0 {
		procGlobalFree.Call(memory)
		return
	}
	app.log("Ссылка скопирована")
}

func (app *application) poll() {
	updated := false

drainLogs:
	for {
		select {
		case message := <-app.logs:
			app.logLines = append(app.logLines, time.Now().Format("15:04:05")+"  "+message)
			updated = true
		default:
			break drainLogs
		}
	}

	lines, offset, err := readNewServiceLog(app.logOffset)
	if err == nil {
		app.logOffset = offset
		app.logLines = append(app.logLines, lines...)
		updated = updated || len(lines) > 0
	}
	if updated {
		if len(app.logLines) > 100 {
			app.logLines = app.logLines[len(app.logLines)-100:]
		}
		app.setText(controlLog, strings.Join(app.logLines, "\r\n"))
	}
	app.refreshServiceState()
	app.updateStats()
}

func (app *application) updateStats() {
	if !app.running {
		app.setText(controlStats, "Служба остановлена · автозапуск при загрузке включён")
		return
	}
	stats, err := readServiceStats()
	if err != nil {
		app.setText(controlStats, "Служба работает · статистика пока недоступна")
		return
	}
	app.setText(controlStats, fmt.Sprintf("Соединения: %d (активно %d, отклонено %d)\r\nWebSocket %d · Cloudflare %d · TCP %d · ↑ %s · ↓ %s",
		stats.Total, stats.Active, stats.Rejected, stats.WebSocket, stats.Cloudflare, stats.TCP, humanBytes(stats.BytesUp), humanBytes(stats.BytesDown)))
}

func (app *application) log(message string) {
	select {
	case app.logs <- message:
	default:
	}
}

func (app *application) text(id int) string {
	handle := app.controls[id]
	length, _, _ := procSendMessage.Call(uintptr(handle), wmGetTextLength, 0, 0)
	buffer := make([]uint16, length+1)
	procSendMessage.Call(uintptr(handle), wmGetText, uintptr(len(buffer)), uintptr(unsafe.Pointer(&buffer[0])))
	return syscall.UTF16ToString(buffer)
}

func (app *application) setText(id int, text string) {
	if handle := app.controls[id]; handle != 0 && app.text(id) != text {
		value, _ := syscall.UTF16PtrFromString(text)
		procSetWindowText.Call(uintptr(handle), uintptr(unsafe.Pointer(value)))
	}
}

func (app *application) checked(id int) bool {
	result, _, _ := procSendMessage.Call(uintptr(app.controls[id]), bmGetCheck, 0, 0)
	return result == 1
}

func (app *application) setChecked(id int, checked bool) {
	procSendMessage.Call(uintptr(app.controls[id]), bmSetCheck, booluintptr(checked), 0)
}

func booluintptr(value bool) uintptr {
	if value {
		return 1
	}
	return 0
}

func humanBytes(bytes int64) string {
	value := float64(bytes)
	units := []string{"Б", "КБ", "МБ", "ГБ", "ТБ"}
	for _, unit := range units {
		if value < 1024 || unit == units[len(units)-1] {
			return fmt.Sprintf("%.1f %s", value, unit)
		}
		value /= 1024
	}
	return "0 Б"
}

func showMessage(window syscall.Handle, text, title string, kind uintptr) {
	textPtr, _ := syscall.UTF16PtrFromString(text)
	titlePtr, _ := syscall.UTF16PtrFromString(title)
	procMessageBox.Call(uintptr(window), uintptr(unsafe.Pointer(textPtr)), uintptr(unsafe.Pointer(titlePtr)), kind)
}
