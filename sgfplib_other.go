//go:build !windows

package main

import "errors"

func newScanner() (scanner, error) {
	return nil, errors.New("the SecuGen SDK is only available on Windows; use -upstream")
}
