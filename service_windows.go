//go:build windows

package main

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	serviceName    = "RetailPayFingerprintAgent"
	serviceDisplay = "RetailPay Fingerprint Agent"
)

func isService() bool {
	ok, _ := svc.IsWindowsService()
	return ok
}

func runService(cfg config) error {
	defer openLog().Close()
	return svc.Run(serviceName, &winService{cfg: cfg})
}

type winService struct{ cfg config }

func (s *winService) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}

	// Keep SgiBioSrv off before taking its port, and every few minutes after.
	var recheck <-chan time.Time
	if s.cfg.upstream == "" {
		enforceSgiBioSrvDisabled()
		t := time.NewTicker(sgiBioSrvCheckEvery)
		defer t.Stop()
		recheck = t.C
	}

	servers, errc, err := startServers(s.cfg)
	if err != nil {
		slog.Error("start failed", "error", err)
		return true, 1
	}
	slog.Info("service running", "version", version, "listen", s.cfg.listen, "upstream", s.cfg.upstream)
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}

	for {
		select {
		case err := <-errc:
			slog.Error("server stopped", "error", err)
			shutdown(servers)
			return true, 2
		case <-recheck:
			enforceSgiBioSrvDisabled()
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				shutdown(servers)
				return false, 0
			}
		}
	}
}

// doubleClickInstall installs with the built-in settings when the exe is opened with no
// command. Without Administrator rights it asks Windows (UAC) to start it again elevated.
func doubleClickInstall() int {
	if !windows.GetCurrentProcessToken().IsElevated() {
		exe, err := os.Executable()
		if err == nil {
			err = windows.ShellExecute(0, windows.StringToUTF16Ptr("runas"),
				windows.StringToUTF16Ptr(exe), nil, nil, windows.SW_NORMAL)
		}
		if err != nil {
			fmt.Println("Administrator rights are needed to install:", err)
			waitForEnter()
			return 1
		}
		return 0 // the elevated copy does the install
	}

	cfg := parseConfig("install", nil)
	cfg.origins = splitList(defaultOrigins)
	fmt.Printf("Installing %s %s...\n", serviceDisplay, version)
	code := 0
	if err := install(cfg); err != nil {
		fmt.Println("\nINSTALL FAILED:", err)
		code = 1
	} else {
		fmt.Printf("\nDone. Restart Chrome/Edge, then open %s/healthz\n", agentURL(cfg))
	}
	waitForEnter()
	return code
}

func waitForEnter() {
	fmt.Print("\nPress Enter to close this window.")
	fmt.Scanln()
}

func install(cfg config) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("run install from an Administrator command prompt")
	}

	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	// Reinstall replaces the old service, keeping the till's certificate.
	if err := removeService(m); err != nil {
		return err
	}
	if cfg.upstream == "" {
		// SgiBioSrv holds the reader and port 8443, and its licence runs out.
		if changed, err := disableSgiBioSrv(m); err != nil {
			fmt.Println("WARNING:", err, "- set it to Disabled in services.msc")
		} else if changed {
			fmt.Println("Stopped and disabled SecuGen WebAPI (" + sgiBioSrvName + "); the agent keeps it disabled.")
		}
	}
	if err := checkPortsFree(cfg.listen); err != nil {
		return err
	}

	exe, err := copySelf(filepath.Join(os.Getenv("ProgramFiles"), serviceDisplay, "secugen-agent.exe"))
	if err != nil {
		return err
	}
	if cfg.upstream == "" {
		installPrereqs(filepath.Dir(exe))
		if err := ensureSDK(filepath.Dir(exe)); err != nil {
			return err
		}
	}

	certFile, _, err := ensureCert(dataDir())
	if err != nil {
		return err
	}
	if out, err := exec.Command("certutil", "-addstore", "-f", "Root", certFile).CombinedOutput(); err != nil {
		return fmt.Errorf("trust certificate: %v: %s", err, out)
	}

	s, err := m.CreateService(serviceName, exe, mgr.Config{
		DisplayName:  serviceDisplay,
		Description:  "Signs SecuGen fingerprint captures for RetailPay POS authorization.",
		StartType:    mgr.StartAutomatic,
		Dependencies: nil,
	}, configArgs(cfg)...)
	if err != nil {
		return fmt.Errorf("create service: %w", err)
	}
	defer s.Close()

	// Restart on every failure: Windows repeats the last action (every minute) after the third.
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.ServiceRestart, Delay: time.Minute},
	}, 86400); err != nil {
		return fmt.Errorf("set service recovery: %w", err)
	}
	// Recovery normally covers only crashes. The agent stops itself with an error code when it
	// can't start (port taken, DLL missing), and those stops must be retried too.
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return fmt.Errorf("set service recovery: %w", err)
	}

	if err := s.Start(); err != nil {
		return fmt.Errorf("start service: %w", err)
	}
	if err := waitRunning(s); err != nil {
		return err
	}
	source := "fingerprint reader via sgfplib.dll"
	if cfg.upstream != "" {
		source = "SecuGen WebAPI at " + cfg.upstream
	}
	fmt.Printf("Installed %s %s\n  listening on %v\n  capturing from %s\n  logs: %s\n",
		serviceDisplay, version, cfg.listen, source, filepath.Join(dataDir(), "agent.log"))
	return nil
}

func uninstallService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	if err := removeService(m); err != nil {
		return err
	}
	exec.Command("certutil", "-delstore", "Root", certCommonName).Run()
	fmt.Println("Uninstalled " + serviceDisplay)
	return nil
}

func removeService(m *mgr.Mgr) error {
	s, err := m.OpenService(serviceName)
	if err != nil {
		return nil // not installed
	}
	defer s.Close()

	stopService(s)
	if err := s.Delete(); err != nil {
		return fmt.Errorf("delete old service: %w", err)
	}
	// The SCM finishes deleting asynchronously; CreateService fails until it has.
	time.Sleep(time.Second)
	return nil
}

// waitRunning waits for the new service to report Running. It reports Running only after its
// HTTPS listeners are up, so a start failure (port taken, DLL missing) shows here.
func waitRunning(s *mgr.Service) error {
	logFile := filepath.Join(dataDir(), "agent.log")
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
		st, err := s.Query()
		if err != nil {
			return fmt.Errorf("query service: %w", err)
		}
		switch st.State {
		case svc.Running:
			return nil
		case svc.Stopped:
			return fmt.Errorf("the service stopped right after starting (Windows will keep retrying every minute); see %s", logFile)
		}
	}
	return fmt.Errorf("the service didn't start within 30 seconds; see %s", logFile)
}

// stopService stops s and waits up to 20 seconds for it to stop.
func stopService(s *mgr.Service) {
	st, err := s.Control(svc.Stop)
	if err != nil {
		return // not running
	}
	for deadline := time.Now().Add(20 * time.Second); st.State != svc.Stopped && time.Now().Before(deadline); {
		time.Sleep(300 * time.Millisecond)
		if st, err = s.Query(); err != nil {
			return
		}
	}
}

// sgiBioSrvName is SecuGen's WebAPI service, which the agent replaces. In native mode it must
// stay off for good: it holds the reader and port 8443, and its licence runs out.
const sgiBioSrvName = "SgiBioSrv"

// sgiBioSrvCheckEvery is how often the running agent re-disables SgiBioSrv if something
// (a SecuGen update or reinstall, or a person in services.msc) turned it back on.
const sgiBioSrvCheckEvery = 5 * time.Minute

// disableSgiBioSrv stops SecuGen's WebAPI service and sets it to Disabled, if it is installed
// and not already stopped and disabled. It is left installed so a till can be rolled back.
// changed reports whether anything had to be done.
func disableSgiBioSrv(m *mgr.Mgr) (changed bool, err error) {
	s, err := m.OpenService(sgiBioSrvName)
	if err != nil {
		return false, nil // not installed
	}
	defer s.Close()

	c, err := s.Config()
	if err != nil {
		return false, fmt.Errorf("read %s config: %w", sgiBioSrvName, err)
	}
	if c.StartType != mgr.StartDisabled {
		c.StartType = mgr.StartDisabled
		c.DelayedAutoStart = false
		if err := s.UpdateConfig(c); err != nil {
			return false, fmt.Errorf("disable %s: %w", sgiBioSrvName, err)
		}
		changed = true
	}
	if st, err := s.Query(); err == nil && st.State != svc.Stopped {
		stopService(s)
		changed = true
	}
	return changed, nil
}

// enforceSgiBioSrvDisabled is disableSgiBioSrv for the running service, which logs instead of printing.
func enforceSgiBioSrvDisabled() {
	m, err := mgr.Connect()
	if err != nil {
		slog.Warn("can't check "+sgiBioSrvName, "error", err)
		return
	}
	defer m.Disconnect()
	changed, err := disableSgiBioSrv(m)
	switch {
	case err != nil:
		slog.Warn("can't disable "+sgiBioSrvName, "error", err)
	case changed:
		slog.Warn(sgiBioSrvName + " was enabled or running again; stopped and disabled it")
	}
}

// checkPortsFree fails if another program already listens on one of the agent's addresses.
func checkPortsFree(addrs []string) error {
	for _, addr := range addrs {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("can't listen on %s (is another program using the port? check with: netstat -ano | findstr %s): %w",
				addr, addr[strings.LastIndex(addr, ":"):], err)
		}
		ln.Close()
	}
	return nil
}

func copySelf(dst string) (string, error) {
	src, err := os.Executable()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return "", err
	}
	return dst, copyFile(src, dst)
}

func copyFile(src, dst string) error {
	if same, _ := filepath.Abs(src); strings.EqualFold(same, dst) {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return fmt.Errorf("copy to %s: %w", dst, err)
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
