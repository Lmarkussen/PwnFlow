package dependencies

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// NetExecExecutable shares the dependency resolver with every execution/probe.
// An explicit override or managed installation is authoritative: an unusable
// selection must not silently fall back to a different PATH executable.
func NetExecExecutable(ctx context.Context) (string, error) {
	path, _, err := findExecutable(ctx, Definition{ID: NetExec, Executable: "nxc"})
	return path, err
}

func selectedNetExec() (string, bool, error) {
	if configured := strings.TrimSpace(os.Getenv("PWNFLOW_NETEXEC")); configured != "" {
		if !filepath.IsAbs(configured) {
			return "", true, fmt.Errorf("PWNFLOW_NETEXEC must be an absolute executable path")
		}
		path, err := exec.LookPath(configured)
		if err != nil {
			return "", true, fmt.Errorf("explicit NetExec %s is unusable: %w", configured, err)
		}
		return path, true, nil
	}
	root, err := filepath.Abs(ToolRoots("NetExec")[0])
	if err != nil {
		return "", true, err
	}
	current := filepath.Join(root, "current")
	_, err = os.Lstat(current)
	if err == nil {
		path := filepath.Join(current, "bin", "nxc")
		found, err := exec.LookPath(path)
		if err != nil {
			return "", true, fmt.Errorf("managed NetExec %s is unusable; run ./install.sh --with-netexec: %w", path, err)
		}
		return found, true, nil
	}
	if !os.IsNotExist(err) {
		return "", true, err
	}
	if data, err := os.ReadFile(filepath.Join(root, "last-update-error")); err == nil {
		return "", true, fmt.Errorf("managed NetExec update failed: %s; no PATH fallback", strings.TrimSpace(string(data)))
	}
	return "", false, nil
}

// NetExecHome is the NetExec state directory PwnFlow runs NetExec with
// (NXC_PATH): its configuration, workspace databases and logs. It sits beside
// the managed NetExec installation.
func NetExecHome() string {
	roots := ToolRoots("NetExec")
	if len(roots) == 0 {
		return ""
	}
	return filepath.Join(roots[0], "home")
}

// ConfigureNetExecHome points every NetExec this process starts at PwnFlow's own
// state directory, unless the operator already set NXC_PATH. A NetExec run by
// hand - often the distribution's older package - keeps ~/.nxc; sharing it made
// the newer managed NetExec stop on an outdated workspace schema, which silently
// disabled whole protocols.
func ConfigureNetExecHome() (string, error) {
	if configured := strings.TrimSpace(os.Getenv("NXC_PATH")); configured != "" {
		return configured, nil
	}
	home := NetExecHome()
	if home == "" {
		return "", fmt.Errorf("no home directory for the NetExec state directory")
	}
	if err := os.MkdirAll(home, 0o700); err != nil {
		return "", fmt.Errorf("create NetExec state directory %s: %w", home, err)
	}
	if err := os.Setenv("NXC_PATH", home); err != nil {
		return "", err
	}
	return home, nil
}
