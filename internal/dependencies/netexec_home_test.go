package dependencies

import (
	"os"
	"path/filepath"
	"testing"
)

func TestConfigureNetExecHomeUsesPwnFlowDirectoryUnlessOperatorSetOne(t *testing.T) {
	tools := t.TempDir()
	t.Setenv("PWNFLOW_TOOLS_DIR", tools)
	t.Setenv("NXC_PATH", "")
	os.Unsetenv("NXC_PATH")
	home, err := ConfigureNetExecHome()
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(tools, "NetExec", "home")
	if home != want || os.Getenv("NXC_PATH") != want {
		t.Fatalf("home=%q NXC_PATH=%q want %q", home, os.Getenv("NXC_PATH"), want)
	}
	info, err := os.Stat(want)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Fatalf("state directory: %v %v", info, err)
	}

	t.Setenv("NXC_PATH", "/srv/operator-nxc")
	if home, err := ConfigureNetExecHome(); err != nil || home != "/srv/operator-nxc" || os.Getenv("NXC_PATH") != "/srv/operator-nxc" {
		t.Fatalf("operator NXC_PATH overridden: %q %v", home, err)
	}
}
