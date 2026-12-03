//go:build windows

package main

import (
	"bytes"
	"embed"
	"fmt"
	"os"
	"path/filepath"
)

// The FDx SDK Pro runtime DLLs, copied into sdk/ by build.sh.
//
//go:embed sdk/*.dll
var sdkFS embed.FS

// ensureSDK writes the embedded SDK DLLs into dir, replacing any that differ.
// dir is the exe's own folder: under Program Files only administrators can plant DLLs there.
func ensureSDK(dir string) error {
	entries, err := sdkFS.ReadDir("sdk")
	if err != nil {
		return err
	}
	for _, e := range entries {
		data, err := sdkFS.ReadFile("sdk/" + e.Name())
		if err != nil {
			return err
		}
		dst := filepath.Join(dir, e.Name())
		if existing, err := os.ReadFile(dst); err == nil && bytes.Equal(existing, data) {
			continue
		}
		tmp := dst + ".new"
		if err := os.WriteFile(tmp, data, 0o644); err != nil {
			return fmt.Errorf("write %s: %w", e.Name(), err)
		}
		if err := os.Rename(tmp, dst); err != nil {
			os.Remove(tmp)
			return fmt.Errorf("replace %s (is another agent running?): %w", e.Name(), err)
		}
	}
	return nil
}
