//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

const (
	wmAppTray = 0x8002
	wmAppShow = 0x8003

	wmLButtonUp     = 0x0202
	wmLButtonDblClk = 0x0203
	wmRButtonUp     = 0x0205

	nimAdd     = 0x00000000
	nimDelete  = 0x00000002
	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004

	mfString       = 0x00000000
	mfSeparator    = 0x00000800
	tpmNonNotify   = 0x0080
	tpmReturnCmd   = 0x0100
	tpmRightButton = 0x0002

	trayOpen = 200
	trayExit = 201
)

var (
	procShellNotifyIcon     = shell32.NewProc("Shell_NotifyIconW")
	procCreatePopupMenu     = user32.NewProc("CreatePopupMenu")
	procAppendMenu          = user32.NewProc("AppendMenuW")
	procDestroyMenu         = user32.NewProc("DestroyMenu")
	procTrackPopupMenu      = user32.NewProc("TrackPopupMenu")
	procGetCursorPos        = user32.NewProc("GetCursorPos")
	procSetForegroundWindow = user32.NewProc("SetForegroundWindow")
)

type trayGUID struct {
	data1 uint32
	data2 uint16
	data3 uint16
	data4 [8]byte
}

type notifyIconData struct {
	size             uint32
	window           syscall.Handle
	id               uint32
	flags            uint32
	callbackMessage  uint32
	icon             syscall.Handle
	tip              [128]uint16
	state            uint32
	stateMask        uint32
	info             [256]uint16
	timeoutOrVersion uint32
	infoTitle        [64]uint16
	infoFlags        uint32
	guid             trayGUID
	balloonIcon      syscall.Handle
}

func (app *application) addTray() bool {
	data := app.trayData(nifMessage | nifIcon | nifTip)
	copy(data.tip[:], syscall.StringToUTF16("TG WS Proxy"))
	result, _, _ := procShellNotifyIcon.Call(nimAdd, uintptr(unsafe.Pointer(&data)))
	return result != 0
}

func (app *application) removeTray() {
	data := app.trayData(0)
	procShellNotifyIcon.Call(nimDelete, uintptr(unsafe.Pointer(&data)))
}

func (app *application) trayData(flags uint32) notifyIconData {
	data := notifyIconData{
		window: app.window, id: 1, flags: flags, callbackMessage: wmAppTray, icon: app.icon,
	}
	data.size = uint32(unsafe.Sizeof(data))
	return data
}

func (app *application) trayEvent(event uintptr) {
	switch uint32(event) {
	case wmLButtonUp, wmLButtonDblClk:
		app.showWindow()
	case wmRButtonUp:
		app.showTrayMenu()
	}
}

func (app *application) showWindow() {
	procShowWindow.Call(uintptr(app.window), swShow)
	procSetForegroundWindow.Call(uintptr(app.window))
}

func (app *application) hideWindow() {
	procShowWindow.Call(uintptr(app.window), 0)
}

func (app *application) showTrayMenu() {
	menu, _, _ := procCreatePopupMenu.Call()
	if menu == 0 {
		return
	}
	defer procDestroyMenu.Call(menu)
	app.appendMenuItem(menu, trayOpen, "Открыть настройки", mfString)
	app.appendMenuItem(menu, controlTelegram, "Открыть в Telegram", mfString)
	app.appendMenuItem(menu, controlCopy, "Копировать ссылку", mfString)
	procAppendMenu.Call(menu, mfSeparator, 0, 0)
	app.appendMenuItem(menu, trayExit, "Выйти из интерфейса", mfString)
	var cursor point
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&cursor)))
	procSetForegroundWindow.Call(uintptr(app.window))
	command, _, _ := procTrackPopupMenu.Call(menu, tpmRightButton|tpmNonNotify|tpmReturnCmd, uintptr(cursor.x), uintptr(cursor.y), 0, uintptr(app.window), 0)
	if command != 0 {
		windowProc(app.window, wmCommand, command, 0)
	}
}

func (app *application) appendMenuItem(menu uintptr, id int, text string, flags uintptr) {
	value, _ := syscall.UTF16PtrFromString(text)
	procAppendMenu.Call(menu, flags, uintptr(id), uintptr(unsafe.Pointer(value)))
}

func (app *application) exit() {
	app.removeTray()
	procDestroyWindow.Call(uintptr(app.window))
}
