//go:build windows

package store

import (
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	hkeyLocalMachine = uintptr(0x80000002)
	hkeyCurrentUser  = uintptr(0x80000001)

	keyRead     = uintptr(0x20019)
	keySetValue = uintptr(0x0002)

	regSZ       = uint32(1)
	regExpandSZ = uint32(2)

	errorFileNotFound = syscall.Errno(2)

	hwndBroadcast      = uintptr(0xFFFF)
	wmSettingChange    = uintptr(0x001A)
	smtoAbortIfHung    = uintptr(0x0002)
	fileAttrReparsePtr = uint32(0x0400)
	invalidFileAttrs   = ^uint32(0)

	machineEnvSubKey = `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`
	userEnvSubKey    = `Environment`
)

var (
	modAdvapi32 = syscall.NewLazyDLL("advapi32.dll")
	modKernel32 = syscall.NewLazyDLL("kernel32.dll")
	modUser32   = syscall.NewLazyDLL("user32.dll")

	procRegOpenKeyExW           = modAdvapi32.NewProc("RegOpenKeyExW")
	procRegQueryValueExW        = modAdvapi32.NewProc("RegQueryValueExW")
	procRegSetValueExW          = modAdvapi32.NewProc("RegSetValueExW")
	procRegCloseKey             = modAdvapi32.NewProc("RegCloseKey")
	procExpandEnvironmentStrW   = modKernel32.NewProc("ExpandEnvironmentStringsW")
	procGetFileAttributesW      = modKernel32.NewProc("GetFileAttributesW")
	procSendMessageTimeoutW     = modUser32.NewProc("SendMessageTimeoutW")
)

// WindowsStore reads and writes the real Windows registry Environment keys.
// Machine (HKLM) is strictly read-only.
type WindowsStore struct{}

// NewSystemStore returns the real Windows registry Store.
func NewSystemStore() Store {
	return &WindowsStore{}
}

func (w *WindowsStore) ReadMachinePath() (RegPathValue, error) {
	return readRegPath(hkeyLocalMachine, machineEnvSubKey, "Path")
}

func (w *WindowsStore) ReadUserPath() (RegPathValue, error) {
	return readRegPath(hkeyCurrentUser, userEnvSubKey, "Path")
}

func (w *WindowsStore) WriteUserPath(raw string, regType RegType) error {
	subKeyPtr, err := syscall.UTF16PtrFromString(userEnvSubKey)
	if err != nil {
		return fmt.Errorf("encode subkey: %w", err)
	}
	var hKey uintptr
	r1, _, _ := procRegOpenKeyExW.Call(
		hkeyCurrentUser,
		uintptr(unsafe.Pointer(subKeyPtr)),
		0,
		keySetValue,
		uintptr(unsafe.Pointer(&hKey)),
	)
	runtime.KeepAlive(subKeyPtr)
	if r1 != 0 {
		return fmt.Errorf("RegOpenKeyExW(HKCU\\%s) failed: %w", userEnvSubKey, syscall.Errno(r1))
	}
	defer procRegCloseKey.Call(hKey)

	valNamePtr, err := syscall.UTF16PtrFromString("Path")
	if err != nil {
		return fmt.Errorf("encode value name: %w", err)
	}
	u16, err := syscall.UTF16FromString(raw)
	if err != nil {
		return fmt.Errorf("encode path value: %w", err)
	}

	var winType uint32
	switch regType {
	case RegExpandSZ:
		winType = regExpandSZ
	default:
		winType = regSZ
	}

	byteLen := uint32(len(u16) * 2)
	r1, _, _ = procRegSetValueExW.Call(
		hKey,
		uintptr(unsafe.Pointer(valNamePtr)),
		0,
		uintptr(winType),
		uintptr(unsafe.Pointer(&u16[0])),
		uintptr(byteLen),
	)
	runtime.KeepAlive(valNamePtr)
	runtime.KeepAlive(u16)
	if r1 != 0 {
		return fmt.Errorf("RegSetValueExW(HKCU\\Environment\\Path) failed: %w", syscall.Errno(r1))
	}
	return nil
}

func (w *WindowsStore) BroadcastEnvChange() error {
	envPtr, err := syscall.UTF16PtrFromString("Environment")
	if err != nil {
		return err
	}
	var result uintptr
	r1, _, callErr := procSendMessageTimeoutW.Call(
		hwndBroadcast,
		wmSettingChange,
		0,
		uintptr(unsafe.Pointer(envPtr)),
		smtoAbortIfHung,
		3000,
		uintptr(unsafe.Pointer(&result)),
	)
	runtime.KeepAlive(envPtr)
	if r1 == 0 {
		return fmt.Errorf("SendMessageTimeoutW(WM_SETTINGCHANGE) failed: %w", callErr)
	}
	return nil
}

func (w *WindowsStore) ProcessPath() string {
	return os.Getenv("PATH")
}

func (w *WindowsStore) PathExt() string {
	return os.Getenv("PATHEXT")
}

func (w *WindowsStore) ExpandEnv(s string) string {
	if s == "" || !ContainsEnvVar(s) {
		return s
	}
	srcPtr, err := syscall.UTF16PtrFromString(s)
	if err != nil {
		return s
	}
	buf := make([]uint16, 32768)
	n, _, _ := procExpandEnvironmentStrW.Call(
		uintptr(unsafe.Pointer(srcPtr)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
	)
	runtime.KeepAlive(srcPtr)
	runtime.KeepAlive(buf)
	if n == 0 {
		return s
	}
	if int(n) > len(buf) {
		buf = make([]uint16, n+1)
		n, _, _ = procExpandEnvironmentStrW.Call(
			uintptr(unsafe.Pointer(srcPtr)),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(len(buf)),
		)
		runtime.KeepAlive(srcPtr)
		runtime.KeepAlive(buf)
		if n == 0 {
			return s
		}
	}
	return syscall.UTF16ToString(buf[:n])
}

func (w *WindowsStore) Getenv(key string) string {
	return os.Getenv(key)
}

func (w *WindowsStore) Stat(path string) (os.FileInfo, error) {
	return os.Stat(path)
}

func (w *WindowsStore) Lstat(path string) (os.FileInfo, error) {
	return os.Lstat(path)
}

func (w *WindowsStore) IsReparsePoint(path string) bool {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	attrs, _, _ := procGetFileAttributesW.Call(uintptr(unsafe.Pointer(p)))
	runtime.KeepAlive(p)
	if uint32(attrs) == invalidFileAttrs {
		return false
	}
	return uint32(attrs)&fileAttrReparsePtr != 0
}

func readRegPath(root uintptr, subKey, valueName string) (RegPathValue, error) {
	subKeyPtr, err := syscall.UTF16PtrFromString(subKey)
	if err != nil {
		return RegPathValue{}, fmt.Errorf("encode subkey: %w", err)
	}
	var hKey uintptr
	r1, _, _ := procRegOpenKeyExW.Call(
		root,
		uintptr(unsafe.Pointer(subKeyPtr)),
		0,
		keyRead,
		uintptr(unsafe.Pointer(&hKey)),
	)
	runtime.KeepAlive(subKeyPtr)
	if r1 != 0 {
		if syscall.Errno(r1) == errorFileNotFound {
			return RegPathValue{Type: RegNone, Exists: false}, nil
		}
		return RegPathValue{}, fmt.Errorf("RegOpenKeyExW(%s) failed: %w", subKey, syscall.Errno(r1))
	}
	defer procRegCloseKey.Call(hKey)

	valNamePtr, err := syscall.UTF16PtrFromString(valueName)
	if err != nil {
		return RegPathValue{}, fmt.Errorf("encode value name: %w", err)
	}

	var valType uint32
	var bufLen uint32
	r1, _, _ = procRegQueryValueExW.Call(
		hKey,
		uintptr(unsafe.Pointer(valNamePtr)),
		0,
		uintptr(unsafe.Pointer(&valType)),
		0,
		uintptr(unsafe.Pointer(&bufLen)),
	)
	runtime.KeepAlive(valNamePtr)
	if r1 != 0 {
		if syscall.Errno(r1) == errorFileNotFound {
			return RegPathValue{Type: RegNone, Exists: false}, nil
		}
		return RegPathValue{}, fmt.Errorf("RegQueryValueExW(%s\\%s) size query failed: %w", subKey, valueName, syscall.Errno(r1))
	}

	if bufLen == 0 {
		return RegPathValue{Raw: "", Type: mapRegType(valType), Exists: true}, nil
	}

	buf := make([]uint16, (bufLen+1)/2+1)
	actualLen := uint32(len(buf) * 2)
	r1, _, _ = procRegQueryValueExW.Call(
		hKey,
		uintptr(unsafe.Pointer(valNamePtr)),
		0,
		uintptr(unsafe.Pointer(&valType)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&actualLen)),
	)
	runtime.KeepAlive(valNamePtr)
	runtime.KeepAlive(buf)
	if r1 != 0 {
		return RegPathValue{}, fmt.Errorf("RegQueryValueExW(%s\\%s) read failed: %w", subKey, valueName, syscall.Errno(r1))
	}

	return RegPathValue{
		Raw:    syscall.UTF16ToString(buf),
		Type:   mapRegType(valType),
		Exists: true,
	}, nil
}

func mapRegType(winType uint32) RegType {
	switch winType {
	case regSZ:
		return RegSZ
	case regExpandSZ:
		return RegExpandSZ
	case 0:
		return RegNone
	default:
		return RegOther
	}
}
