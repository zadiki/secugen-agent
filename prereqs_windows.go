//go:build windows

package main

import (
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// Optional prerequisites copied into bundle/ by build.sh:
//
//	bundle/secugen-driver.msi  SecuGen USB device driver installer (x64 MSI from SgDrvSetupUniversal.exe)
//	bundle/driver/...          or the driver package itself (.inf, .cat, .sys, ...), added with pnputil
//	bundle/vc_redist.x64.exe   Microsoft Visual C++ 2015-2022 Redistributable (x64)
//
//go:embed all:bundle
var bundleFS embed.FS

const (
	vcRedistName  = "vc_redist.x64.exe"
	driverMSIName = "secugen-driver.msi"
)

// installPrereqs installs the bundled VC++ runtime (when missing) and SecuGen driver
// before the agent's service starts. Failures here are warnings: the reader may already
// work, and the healthz check shows if it doesn't.
func installPrereqs(dir string) {
	if !hasVCRuntime() {
		if data, err := bundleFS.ReadFile("bundle/" + vcRedistName); err == nil {
			fmt.Println("Installing Microsoft Visual C++ Redistributable (x64)...")
			if err := runVCRedist(dir, data); err != nil {
				fmt.Println("WARNING:", err)
			}
		}
		if !hasVCRuntime() {
			fmt.Println("WARNING: install the Microsoft Visual C++ 2015-2022 Redistributable (x64); the SecuGen SDK needs vcruntime140.dll")
		}
	}

	if data, err := bundleFS.ReadFile("bundle/" + driverMSIName); err == nil {
		fmt.Println("Installing SecuGen USB device driver...")
		if err := runDriverMSI(dir, data); err != nil {
			fmt.Println("WARNING:", err)
		}
	}
	if _, err := fs.Stat(bundleFS, "bundle/driver"); err == nil {
		fmt.Println("Installing SecuGen USB device driver...")
		if err := installDriver(dir); err != nil {
			fmt.Println("WARNING:", err)
		}
	}
}

func hasVCRuntime() bool {
	h, err := windows.LoadLibrary("vcruntime140.dll")
	if err != nil {
		return false
	}
	windows.FreeLibrary(h)
	return true
}

func runVCRedist(dir string, data []byte) error {
	path := filepath.Join(dir, vcRedistName)
	if err := os.WriteFile(path, data, 0o755); err != nil {
		return err
	}
	defer os.Remove(path)

	err := exec.Command(path, "/install", "/quiet", "/norestart").Run()
	switch code := exitCode(err); code {
	case 0, 1638: // installed, or a newer version is already there
		return nil
	case 3010:
		fmt.Println("  Visual C++ runtime installed; Windows wants a restart to finish.")
		return nil
	default:
		return fmt.Errorf("Visual C++ Redistributable setup failed (exit code %d)", code)
	}
}

// runDriverMSI installs SecuGen's driver MSI silently, logging to the agent's data folder.
func runDriverMSI(dir string, data []byte) error {
	path := filepath.Join(dir, driverMSIName)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return err
	}
	defer os.Remove(path) // Windows Installer keeps its own cached copy

	if err := os.MkdirAll(dataDir(), 0o755); err != nil {
		return err
	}
	logFile := filepath.Join(dataDir(), "driver-install.log")
	err := exec.Command("msiexec", "/i", path, "ALLUSERS=1", "/qn", "/norestart", "/l*v", logFile).Run()
	switch code := exitCode(err); code {
	case 0, 1638: // installed, or this or a newer version is already there
		return nil
	case 3010, 1641:
		fmt.Println("  Driver installed; restart Windows before using the reader.")
		return nil
	default:
		return fmt.Errorf("SecuGen driver setup failed (msiexec exit code %d); see %s", code, logFile)
	}
}

func installDriver(dir string) error {
	driverDir := filepath.Join(dir, "driver")
	if err := os.RemoveAll(driverDir); err != nil {
		return err
	}
	var infs []string
	err := fs.WalkDir(bundleFS, "bundle/driver", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		dst := filepath.Join(dir, filepath.FromSlash(strings.TrimPrefix(p, "bundle/")))
		if d.IsDir() {
			return os.MkdirAll(dst, 0o755)
		}
		data, err := bundleFS.ReadFile(p)
		if err != nil {
			return err
		}
		if strings.EqualFold(filepath.Ext(p), ".inf") {
			infs = append(infs, dst)
		}
		return os.WriteFile(dst, data, 0o644)
	})
	if err != nil {
		return fmt.Errorf("unpack driver: %w", err)
	}
	if len(infs) == 0 {
		return errors.New("the bundled driver has no .inf file")
	}

	// pnputil adds the signed package to the Windows driver store and installs it on any
	// matching reader that is plugged in; readers plugged in later pick it up automatically.
	var failed []string
	for _, inf := range infs {
		out, err := exec.Command("pnputil", "/add-driver", inf, "/install").CombinedOutput()
		switch code := exitCode(err); code {
		case 0, 259: // added; or added but no plugged-in device needed it
		case 3010:
			fmt.Println("  Driver installed; restart Windows before using the reader.")
		default:
			failed = append(failed, fmt.Sprintf("%s (exit code %d): %s", filepath.Base(inf), code, strings.TrimSpace(string(out))))
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("driver install failed: %s", strings.Join(failed, "; "))
	}
	return nil
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return -1
}
