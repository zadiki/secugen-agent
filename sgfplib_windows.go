//go:build windows

package main

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Values from sgfplib.h (FDx SDK Pro for Windows).
const (
	sgDevAuto     = 0xFF
	sgDevFDU04    = 0x05 // Hamster IV (258x336), in case auto detect fails
	usbAutoDetect = 0x3BC + 1
)

// sgDeviceInfo mirrors SGDeviceInfoParam.
type sgDeviceInfo struct {
	DeviceID    uint32
	DeviceSN    [16]byte
	ComPort     uint32
	ComSpeed    uint32
	ImageWidth  uint32
	ImageHeight uint32
	Contrast    uint32
	Brightness  uint32
	Gain        uint32
	ImageDPI    uint32
	FWVersion   uint32
}

// sgfpm drives the reader through sgfplib.dll. The reader takes one capture at a time,
// so captures are serialised; the device is opened lazily and reopened after a failure.
type sgfpm struct {
	busy chan struct{}

	create, terminate, init, openDevice, closeDevice, getDeviceInfo,
	getImageEx, getImageQuality, computeNFIQ *windows.LazyProc

	handle uintptr
	info   sgDeviceInfo
}

func newScanner() (scanner, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	dir := filepath.Dir(exe)
	if err := ensureSDK(dir); err != nil {
		return nil, err
	}
	// sgfplib.dll loads sgfpamx.dll and sgwsqlib.dll by name; the reader's own driver DLL
	// (sgfdu04x64.dll for the Hamster IV) comes from SecuGen's driver install in System32.
	if err := windows.SetDllDirectory(dir); err != nil {
		return nil, fmt.Errorf("set DLL directory: %w", err)
	}
	dll := windows.NewLazyDLL(filepath.Join(dir, "sgfplib.dll"))
	if err := dll.Load(); err != nil {
		if h, rerr := windows.LoadLibrary("vcruntime140.dll"); rerr == nil {
			windows.FreeLibrary(h)
			return nil, fmt.Errorf("load sgfplib.dll: %w", err)
		}
		return nil, fmt.Errorf("load sgfplib.dll: install the Microsoft Visual C++ 2015-2022 Redistributable (x64): %w", err)
	}

	s := &sgfpm{busy: make(chan struct{}, 1)}
	procs := map[string]**windows.LazyProc{
		"SGFPM_Create":          &s.create,
		"SGFPM_Terminate":       &s.terminate,
		"SGFPM_Init":            &s.init,
		"SGFPM_OpenDevice":      &s.openDevice,
		"SGFPM_CloseDevice":     &s.closeDevice,
		"SGFPM_GetDeviceInfo":   &s.getDeviceInfo,
		"SGFPM_GetImageEx":      &s.getImageEx,
		"SGFPM_GetImageQuality": &s.getImageQuality,
	}
	for name, p := range procs {
		*p = dll.NewProc(name)
		if err := (*p).Find(); err != nil {
			return nil, fmt.Errorf("sgfplib.dll has no %s: %w", name, err)
		}
	}
	// Older SDKs cannot compute NFIQ; captures then carry no NFIQ.
	if p := dll.NewProc("SGFPM_ComputeNFIQ"); p.Find() == nil {
		s.computeNFIQ = p
	}
	return s, nil
}

func (s *sgfpm) Capture(ctx context.Context, timeoutMs, minQuality int) (*scan, uint32) {
	select {
	case s.busy <- struct{}{}:
		defer func() { <-s.busy }()
	case <-ctx.Done():
		return nil, errAgent
	}

	if code := s.ensureOpen(); code != errNone {
		return nil, code
	}

	w, h := int(s.info.ImageWidth), int(s.info.ImageHeight)
	buf := make([]byte, w*h)
	code := call(s.getImageEx, s.handle, uintptr(unsafe.Pointer(&buf[0])), uintptr(timeoutMs), 0, uintptr(minQuality))
	if code != errNone {
		if code != errTimeout {
			slog.Warn("capture failed; reopening reader", "error_code", code)
			s.reset()
		}
		return nil, code
	}

	out := &scan{
		Pixels: buf,
		Width:  w,
		Height: h,
		DPI:    int(s.info.ImageDPI),
		Serial: string(bytes.TrimRight(s.info.DeviceSN[:], "\x00 ")),
	}
	var quality uint32
	if call(s.getImageQuality, s.handle, uintptr(w), uintptr(h), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&quality))) == errNone {
		out.Quality = int(quality)
	}
	if s.computeNFIQ != nil {
		if n := call(s.computeNFIQ, s.handle, uintptr(unsafe.Pointer(&buf[0])), uintptr(w), uintptr(h)); n >= 1 && n <= 5 {
			out.NFIQ = int(n)
		}
	}
	return out, errNone
}

func (s *sgfpm) ensureOpen() uint32 {
	if s.handle != 0 {
		return errNone
	}

	var h uintptr
	if code := call(s.create, uintptr(unsafe.Pointer(&h))); code != errNone {
		return code
	}
	code := call(s.init, h, sgDevAuto)
	if code != errNone {
		code = call(s.init, h, sgDevFDU04)
	}
	if code == errNone {
		code = call(s.openDevice, h, usbAutoDetect)
	}
	var info sgDeviceInfo
	if code == errNone {
		code = call(s.getDeviceInfo, h, uintptr(unsafe.Pointer(&info)))
	}
	if code == errNone && (info.ImageWidth == 0 || info.ImageHeight == 0 || info.ImageWidth*info.ImageHeight > 4<<20) {
		code = errDeviceNotFound
	}
	if code != errNone {
		call(s.closeDevice, h)
		call(s.terminate, h)
		slog.Warn("fingerprint reader not ready", "error_code", code)
		return code
	}

	s.handle, s.info = h, info
	slog.Info("fingerprint reader opened", "width", info.ImageWidth, "height", info.ImageHeight, "dpi", info.ImageDPI)
	return errNone
}

func (s *sgfpm) reset() {
	call(s.closeDevice, s.handle)
	call(s.terminate, s.handle)
	s.handle = 0
}

func call(p *windows.LazyProc, args ...uintptr) uint32 {
	r, _, _ := p.Call(args...)
	return uint32(r)
}
