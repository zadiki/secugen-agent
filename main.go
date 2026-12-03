// Command secugen-agent is the trusted fingerprint capture agent that runs on each Windows till.
//
// It serves SecuGen's WebAPI SGIFPCapture call, capturing from the reader through the
// FDx SDK Pro (sgfplib.dll), and adds Hmac = hex(HMAC-SHA256(secret, Challenge + ":" + BMPBase64))
// to every successful capture that carried a server challenge, so Laravel can prove the scan is fresh.
// With -upstream it instead signs captures proxied from SecuGen's own SgiBioSrv.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Set at build time: -ldflags "-X main.agentHMAC=<SECUGEN_AGENT_HMAC>"
var agentHMAC string

var version = "dev"

// Set at build time from SECUGEN_AGENT_ORIGINS: the -origins a double-click install uses.
var defaultOrigins string

type config struct {
	listen   []string
	upstream string
	origins  []string
}

func main() {
	if len(os.Args) < 2 {
		// Opened from Explorer (double-click or "Run as administrator"): install.
		os.Exit(doubleClickInstall())
	}

	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "run":
		err = run(parseConfig(cmd, args))
	case "install":
		err = install(parseConfig(cmd, args))
	case "uninstall":
		err = uninstallService()
	case "version":
		fmt.Println(version)
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		slog.Error("secugen-agent failed", "command", cmd, "error", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: secugen-agent <command> [flags]

Opened with no command (double-click), it installs with the built-in settings,
asking Windows for Administrator rights first if needed.

commands:
  install    copy the exe and SecuGen DLLs beside it to Program Files, create and trust the localhost certificate,
             and register the Windows service (run as Administrator)
  uninstall  remove the Windows service and the trusted certificate
  run        run in the foreground (also what the service runs)
  version    print the build version

flags (run, install):`)
	newFlagSet("run", &config{}).PrintDefaults()
}

func newFlagSet(name string, cfg *config) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	fs.Func("listen", "comma-separated addresses to serve HTTPS on (default 127.0.0.1:8443,[::1]:8443; with -upstream 127.0.0.1:8444,[::1]:8444)", func(v string) error {
		cfg.listen = splitList(v)
		return nil
	})
	fs.StringVar(&cfg.upstream, "upstream", "", "capture through SecuGen WebAPI (SgiBioSrv) at this loopback URL, e.g. https://localhost:8443, instead of the reader directly")
	fs.Func("origins", "comma-separated browser origins allowed to call the agent, e.g. https://pos.example.com or https://*.example.com for any subdomain (default: any)", func(v string) error {
		cfg.origins = splitList(v)
		return nil
	})
	return fs
}

func parseConfig(name string, args []string) config {
	cfg := config{}
	fs := newFlagSet(name, &cfg)
	fs.Parse(args)
	if len(cfg.listen) == 0 {
		cfg.listen = defaultListen(cfg.upstream)
	}
	return cfg
}

// defaultListen takes over SgiBioSrv's port 8443, which bizwiz uses when POS_FINGERPRINT_AGENT_URL
// is unset. In front of SgiBioSrv (-upstream), which keeps 8443, the agent uses 8444.
func defaultListen(upstream string) []string {
	if upstream != "" {
		return []string{"127.0.0.1:8444", "[::1]:8444"}
	}
	return []string{"127.0.0.1:8443", "[::1]:8443"}
}

// agentURL is the address bizwiz should call for cfg, e.g. https://localhost:8443.
func agentURL(cfg config) string {
	port := "8443"
	if len(cfg.listen) > 0 {
		if _, p, err := net.SplitHostPort(cfg.listen[0]); err == nil {
			port = p
		}
	}
	return "https://localhost:" + port
}

// configArgs turns cfg back into flags, so the service starts with what install was given.
func configArgs(cfg config) []string {
	args := []string{"run", "-listen", strings.Join(cfg.listen, ",")}
	if cfg.upstream != "" {
		args = append(args, "-upstream", cfg.upstream)
	}
	if len(cfg.origins) > 0 {
		args = append(args, "-origins", strings.Join(cfg.origins, ","))
	}
	return args
}

func splitList(v string) []string {
	var out []string
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, strings.TrimRight(s, "/"))
		}
	}
	return out
}

func dataDir() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("ProgramData"), "RetailPayFingerprintAgent")
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = os.TempDir()
	}
	return filepath.Join(dir, "retailpay-fingerprint-agent")
}

func run(cfg config) error {
	if isService() {
		return runService(cfg)
	}

	servers, errc, err := startServers(cfg)
	if err != nil {
		return err
	}
	slog.Info("secugen-agent listening", "version", version, "listen", cfg.listen, "upstream", cfg.upstream)

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	select {
	case err = <-errc:
	case <-stop:
	}
	shutdown(servers)
	return err
}

func startServers(cfg config) ([]*http.Server, <-chan error, error) {
	if agentHMAC == "" {
		return nil, nil, errors.New("built without SECUGEN_AGENT_HMAC; rebuild with build.sh")
	}

	certFile, keyFile, err := ensureCert(dataDir())
	if err != nil {
		return nil, nil, err
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, nil, fmt.Errorf("load certificate: %w", err)
	}

	var device scanner
	if cfg.upstream == "" {
		if device, err = newScanner(); err != nil {
			return nil, nil, err
		}
	}
	handler, err := newAgent(cfg, device, []byte(agentHMAC))
	if err != nil {
		return nil, nil, err
	}

	errc := make(chan error, len(cfg.listen))
	var servers []*http.Server
	for _, addr := range cfg.listen {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			shutdown(servers)
			return nil, nil, fmt.Errorf("listen %s: %w", addr, err)
		}
		srv := &http.Server{
			Handler:           handler,
			TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
			ReadHeaderTimeout: 10 * time.Second,
			ErrorLog:          slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug),
		}
		servers = append(servers, srv)
		go func() {
			if err := srv.ServeTLS(ln, "", ""); !errors.Is(err, http.ErrServerClosed) {
				errc <- err
			}
		}()
	}
	return servers, errc, nil
}

func shutdown(servers []*http.Server) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for _, srv := range servers {
		srv.Shutdown(ctx)
	}
}

// openLog sends logs to a file in the data directory; a service has no console.
func openLog() io.Closer {
	if err := os.MkdirAll(dataDir(), 0o755); err != nil {
		return io.NopCloser(nil)
	}
	f, err := os.OpenFile(filepath.Join(dataDir(), "agent.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return io.NopCloser(nil)
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(f, nil)))
	return f
}
