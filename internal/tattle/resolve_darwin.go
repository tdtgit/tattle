//go:build darwin

package tattle

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// resolveApp resolves a macOS .app bundle to its CFBundleExecutable.
func resolveApp(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	plist := filepath.Join(abs, "Contents", "Info.plist")
	if _, err := os.Stat(plist); err != nil {
		return "", fmt.Errorf("%s is a directory but not an app bundle (missing Contents/Info.plist)", path)
	}
	out, err := exec.Command("/usr/bin/plutil", "-extract", "CFBundleExecutable", "raw", "-o", "-", plist).Output()
	if err != nil {
		return "", fmt.Errorf("read CFBundleExecutable from %s: %w", plist, err)
	}
	name := strings.TrimSpace(string(out))
	if name == "" {
		return "", fmt.Errorf("empty CFBundleExecutable in %s", plist)
	}
	exe := filepath.Join(abs, "Contents", "MacOS", name)
	if _, err := os.Stat(exe); err != nil {
		return "", fmt.Errorf("bundle executable not found: %s", exe)
	}
	return exe, nil
}
