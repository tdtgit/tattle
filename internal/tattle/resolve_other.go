//go:build !darwin

package tattle

import "fmt"

func resolveApp(path string) (string, error) {
	return "", fmt.Errorf("%s is a directory; app bundle targets are only supported on macOS", path)
}
