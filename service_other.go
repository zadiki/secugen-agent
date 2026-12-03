//go:build !windows

package main

import "errors"

var errWindowsOnly = errors.New("the service commands only work on Windows; use run")

func doubleClickInstall() int {
	usage()
	return 2
}

func isService() bool { return false }

func runService(config) error { return errWindowsOnly }

func install(config) error { return errWindowsOnly }

func uninstallService() error { return errWindowsOnly }
