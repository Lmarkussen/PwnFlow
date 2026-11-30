package pwnflow

import (
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/pwnflow/pwnflow/internal/modules/netexec"
)

// The standalone installer is a repository-root file: that is the documented,
// single location operators run, and it must stay executable.
func TestInstallerLivesAtRepositoryRoot(t *testing.T) {
	info, err := os.Stat("install.sh")
	if err != nil {
		t.Fatalf("install.sh is missing from the repository root: %v", err)
	}
	if info.Mode().Perm()&0o111 == 0 {
		t.Fatalf("install.sh is not executable: %v", info.Mode())
	}
	if _, err := os.Stat(filepath.Join("scripts", "install.sh")); err == nil {
		t.Fatal("a second installer copy still exists under scripts/")
	}
}

// No source, documentation, or build file may still point at the old location.
func TestNoObsoleteInstallerReferences(t *testing.T) {
	needle := "scripts" + "/install.sh"
	err := filepath.WalkDir(".", func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", "bin", "results":
				return fs.SkipDir
			}
			return nil
		}
		contents, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		if strings.Contains(string(contents), needle) {
			t.Errorf("%s still references the old installer location", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

const (
	ampleFreeSpaceKB        = 2147483648 // 2 TiB
	insufficientFreeSpaceKB = 102400     // 100 MiB
)

func runInstaller(t *testing.T, bin string, args ...string) (string, error) {
	t.Helper()
	stdout, stderr, err := runInstallerSplit(t, bin, args...)
	return stdout + stderr, err
}

// runInstallerSplit captures stdout and stderr separately. The installer's own
// narration (progress lines and the final summary) must be readable on stdout
// alone, because that is the stream operators and logs keep; captured output that
// merges the streams cannot detect narration that was stranded on stderr.
func runInstallerSplit(t *testing.T, bin string, args ...string) (string, string, error) {
	t.Helper()
	command := exec.Command("bash", append([]string{"install.sh"}, args...)...)
	command.Dir = filepath.Dir("install.sh")
	env := os.Environ()
	if os.Getenv("PWNFlow_OS_RELEASE") == "" {
		osRelease := filepath.Join(bin, "test-os-release")
		if err := os.WriteFile(osRelease, []byte("ID=kali\nID_LIKE=debian\n"), 0600); err != nil {
			t.Fatal(err)
		}
		env = append(env, "PWNFlow_OS_RELEASE="+osRelease)
	}
	pathSet := false
	for index, value := range env {
		if strings.HasPrefix(value, "PATH=") {
			env[index] = "PATH=" + bin
			command.Env = env
			pathSet = true
			break
		}
	}
	if !pathSet {
		command.Env = append(env, "PATH="+bin)
	}
	var stdout, stderr strings.Builder
	command.Stdout = &stdout
	command.Stderr = &stderr
	err := command.Run()
	return stdout.String(), stderr.String(), err
}

func writeBuildToolMocks(t *testing.T, bin string) {
	t.Helper()
	writeExecutable(t, bin, "go", `if [ "$1" = "version" ]; then echo 'go version go1.24.1 linux/amd64'; exit 0; fi; exit 0`)
	writeExecutable(t, bin, "make", `if [ "$1" = "--version" ]; then echo 'GNU Make 4.4'; exit 0; fi; exit 0`)
}

func writeExecutable(t *testing.T, directory, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(directory, name), []byte("#!/bin/sh\n"+body+"\n"), 0700); err != nil {
		t.Fatal(err)
	}
}

// writeAvailableSpaceMock replaces df so a test decides how much free space the
// installer observes for a Cargo build directory.
func writeAvailableSpaceMock(t *testing.T, bin string, availableKB int) {
	t.Helper()
	writeExecutable(t, bin, "df", fmt.Sprintf("printf '%%s\\n' '    Avail' '%d'", availableKB))
}

// writeCargoPrerequisiteMocks satisfies every native prerequisite and filesystem
// helper the installer uses before and around the Cargo call.
func writeCargoPrerequisiteMocks(t *testing.T, bin string) {
	t.Helper()
	writeExecutable(t, bin, "rustc", `echo 'rustc 1.95.0'; exit 0`)
	for _, name := range []string{"cc", "clang", "pkg-config", "gcc"} {
		writeExecutable(t, bin, name, `exit 0`)
	}
	writeExecutable(t, bin, "dpkg-query", `printf '%s\n' 'install ok installed'`)
	writeExecutable(t, bin, "grep", `exec /usr/bin/grep "$@"`)
	writeExecutable(t, bin, "mkdir", `exec /usr/bin/mkdir "$@"`)
	writeAvailableSpaceMock(t, bin, ampleFreeSpaceKB)
}

func writeFailingPackageManagerMocks(t *testing.T, bin string) {
	t.Helper()
	writeExecutable(t, bin, "apt-get", `echo apt-should-not-run >&2; exit 99`)
	writeExecutable(t, bin, "apt-cache", `echo apt-cache-should-not-run >&2; exit 99`)
	writeExecutable(t, bin, "sudo", `echo sudo-should-not-run >&2; exit 99`)
	writeExecutable(t, bin, "pipx", `echo pipx-should-not-run >&2; exit 99`)
}

// writeCertipyADCSMock writes a stand-in for Certipy's AD CS tool under the
// command name the installer is expected to find. It answers the capability
// probes the installer performs: the AD CS banner, the find action, and the find
// arguments PwnFlow's modules pass.
func writeCertipyADCSMock(t *testing.T, directory, name string) {
	t.Helper()
	writeExecutable(t, directory, name, `case "$1" in
--version) echo 'Certipy v5.1.0 - by Oliver Lyak (ly4k)' >&2 ;;
--help) echo 'Active Directory Certificate Services enumeration and abuse'; echo '    find                Enumerate AD CS' ;;
find) echo 'Discover and analyze Active Directory Certificate Services components.'; echo '-dc-only -dc-ip -u -p -ldap-scheme -ldap-port -json -text -output -enabled -vulnerable' ;;
*) exit 1 ;;
esac`)
}

// writeUnrelatedCertipyMock writes a different program that happens to be called
// certipy. It must never be mistaken for the AD CS tool.
func writeUnrelatedCertipyMock(t *testing.T, directory, name string) {
	t.Helper()
	writeExecutable(t, directory, name, `case "$1" in
--version) echo 'certipy 0.1 - certificate helper' ;;
*) echo 'certificate helper: no AD CS support'; exit 0 ;;
esac`)
}

func readLoggedTMPDIR(t *testing.T, logPath string) string {
	t.Helper()
	contents, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("cargo recorded no TMPDIR: %v", err)
	}
	return strings.TrimSpace(string(contents))
}

// The default invocation manages supported dependencies without reaching for
// APT, sudo, or retired BloodHound components when all fixtures are present.

// installSCCMToolLayouts puts a functional SCCMhunter and PXEThief layout in the
// tools root, so a default installer run reuses them instead of installing.
func installSCCMToolLayouts(t *testing.T, bin string) {
	t.Helper()
	// A verified checkout reports its recorded revision through git.
	writeExecutable(t, bin, "git", `case "$*" in *"rev-parse HEAD"*) echo "8ca8a7905c3aec98b9b1e610c03688cbd361ddb0" ;; esac; exit 0`)
	toolsRoot := t.TempDir()
	t.Setenv("PWNFLOW_TOOLS_DIR", toolsRoot)
	for _, tool := range []struct{ root, script string }{{"sccmhunter", "sccmhunter.py"}, {"PXEThief", "pxethief.py"}} {
		if err := os.MkdirAll(filepath.Join(toolsRoot, tool.root, ".venv", "bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(toolsRoot, tool.root, ".git"), 0o755); err != nil {
			t.Fatal(err)
		}
		writeExecutable(t, filepath.Join(toolsRoot, tool.root, ".venv", "bin"), "python3", `case "$2" in
--help) echo "Commands:"; echo "  find  Enumerate LDAP for SCCM assets."; echo "  show  Show and/or recon table results."; exit 0 ;;
find) if [ "$3" = "--help" ]; then echo "-u -p -d -dc-ip -ldaps"; exit 0; fi; exit 0 ;;
esac
exit 0`)
		files := map[string]string{tool.script: "# entry\n", "requirements.txt": "scapy\n", "settings.ini": "auto_exploit_blank_password = 0\n", ".pwnflow-pr11": "8ca8a7905c3aec98b9b1e610c03688cbd361ddb0\n"}
		for name, contents := range files {
			if err := os.WriteFile(filepath.Join(toolsRoot, tool.root, name), []byte(contents), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	installNetworkToolLayouts(t, bin, toolsRoot)
	mockNetExecUpstream(t, bin, true)
}

// installNetworkToolLayouts adds the NetworkHound and RelayKing checkouts the way
// their upstream entry points behave: the help text documents the options PwnFlow
// builds, and RelayKing prints its usage and then exits non-zero, which the
// installer has to accept.
func installNetworkToolLayouts(t *testing.T, bin, toolsRoot string) {
	t.Helper()
	tools := []struct {
		root, script, help string
	}{
		{
			root: "NetworkHound", script: "NetworkHound.py",
			help: "--dc --domain --user --password --networks --output --port-scan --ports --scan-timeout --scan-threads",
		},
		{
			root: "RelayKing", script: "relayking.py",
			help: "--audit --protocols --dc-ip --output-file --proto-portscan --ntlmv1 --gen-relay-list --threads -o",
		},
	}
	for _, tool := range tools {
		root := filepath.Join(toolsRoot, tool.root)
		if err := os.MkdirAll(filepath.Join(root, ".venv", "bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(root, ".git"), 0o755); err != nil {
			t.Fatal(err)
		}
		help := tool.help
		// The usage text is printed for any invocation, and the exit status is
		// non-zero like RelayKing's own help: the installer judges the text, not
		// the status.
		writeExecutable(t, filepath.Join(root, ".venv", "bin"), "python3", "printf '%s\\n' '"+help+"'\nexit 1")
		// A checkout that has to be prepared goes through pip; providing it keeps
		// the fixture honest about what the installer needs.
		writeExecutable(t, filepath.Join(root, ".venv", "bin"), "pip3", "exit 0")
		files := map[string]string{tool.script: "# entry\n", "requirements.txt": "impacket\n", ".pwnflow-revision": "47ea549\n"}
		for name, contents := range files {
			if err := os.WriteFile(filepath.Join(root, name), []byte(contents), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	// The specialist integrations are also preinstalled fixtures: the default
	// installer must check them without invoking package managers or the network.
	sccmSecrets := filepath.Join(toolsRoot, "SCCMSecrets", ".venv", "bin")
	if err := os.MkdirAll(sccmSecrets, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(toolsRoot, "SCCMSecrets", "SCCMSecrets.py"), []byte("# entry\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeExecutable(t, sccmSecrets, "python3", `echo SCCMSecrets; exit 0`)
	writeExecutable(t, bin, "bloodyAD", `echo --detail`)
	for name, banner := range map[string]string{"mssqlrelay": "Microsoft SQL Relaying Tool", "mssqlpwner": "MSSQL Pwner", "gpoParser": "GPO Analysis Tool", "ghostspn": "ghostSPN"} {
		writeExecutable(t, bin, name, fmt.Sprintf("echo %q; exit 0", banner))
	}
	writeExecutable(t, bin, "masscan", `if [ "$1" = "--version" ]; then echo "masscan 1.3.2"; exit 0; fi; exit 1`)
}

func TestInstallerDefaultChecksAllSupportedDependencies(t *testing.T) {
	bin := t.TempDir()
	writeBuildToolMocks(t, bin)
	installSCCMToolLayouts(t, bin)
	writeExecutable(t, bin, "nxc", mockNetExecListing()+`if [ "$1" = "--help" ]; then exit 0; fi; if [ "$1" = "--version" ]; then echo fake-nxc; exit 0; fi; exit 1`)
	writeExecutable(t, bin, "rusthound-ce", `if [ "$1" = "--help" ]; then exit 0; fi`)
	writeCertipyADCSMock(t, bin, "certipy-ad")
	writeExecutable(t, bin, "dpkg-query", `printf '%s\n' 'ii  9.8.0~rc3-0kali1'`)
	writeFailingPackageManagerMocks(t, bin)

	output, err := runInstaller(t, bin)
	if err != nil {
		t.Fatalf("default installer check failed: %v\n%s", err, output)
	}
	for _, want := range []string{
		"NetExec verified:",
		"RustHound-CE already installed and functional",
		"Certipy already installed and functional",
		"NetworkHound already installed and functional",
		"RelayKing already installed and functional",
		"NetExec: Already current",
		"RustHound-CE: Already installed",
		"Certipy: Already installed",
		"NetworkHound: Already installed",
		"RelayKing: Already installed",
		"Masscan: Already installed",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("output missing %q: %s", want, output)
		}
	}
	for _, unwanted := range []string{
		"apt-should-not-run",
		"apt-cache-should-not-run",
		"sudo-should-not-run",
		"pipx-should-not-run",
		"BloodHound CE:",
		"BloodHound CE Python",
	} {
		if strings.Contains(output, unwanted) {
			t.Errorf("default installer referenced %q: %s", unwanted, output)
		}
	}
}

func TestInstallerSkipsExistingNetExecWithoutAPT(t *testing.T) {
	bin := t.TempDir()
	mockNetExecUpstream(t, bin, true)
	writeExecutable(t, bin, "nxc", mockNetExecListing()+`if [ "$1" = "--help" ]; then echo working; exit 0; fi`)
	writeExecutable(t, bin, "apt-get", `echo apt-should-not-run >&2; exit 99`)
	output, err := runInstaller(t, bin, "--with-netexec")
	if err != nil || !strings.Contains(output, "NetExec: Already current") {
		t.Fatalf("existing tool was not skipped: err=%v\n%s", err, output)
	}
	if strings.Contains(output, "apt-should-not-run") {
		t.Fatal("installer invoked APT for a functional existing tool")
	}
}

func TestInstallerDetectsArchAndUsesPacman(t *testing.T) {
	for _, tc := range []struct{ name, release, id string }{
		{"arch", "ID=arch\n", "arch"},
		{"arch-like", "ID=arch\nID_LIKE=arch\n", "arch"},
		{"omarchy", "ID=omarchy\n", "omarchy"},
		{"omarchy-like", "ID=omarchy\nID_LIKE=arch\n", "omarchy"},
		{"cachyos", "ID=cachyos\n", "cachyos"},
		{"cachyos-like", "ID=cachyos\nID_LIKE=arch\n", "cachyos"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin := t.TempDir()
			osRelease := filepath.Join(t.TempDir(), "os-release")
			if err := os.WriteFile(osRelease, []byte(tc.release), 0600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PWNFlow_OS_RELEASE", osRelease)
			t.Setenv("PWNFlow_ASSUME_YES", "1")
			t.Setenv("MOCK_BIN", bin)
			log := filepath.Join(t.TempDir(), "pacman.log")
			t.Setenv("MOCK_PACMAN_LOG", log)
			writeExecutable(t, bin, "pacman", `printf '%s\n' "$*" >> "$MOCK_PACMAN_LOG"
case "$1" in
-Sp) echo 'masscan 1.3.2';;
--sync) printf '%s\n' '#!/bin/sh' 'if [ "$1" = "--version" ]; then echo "masscan 1.3.2"; exit 0; fi; exit 1' > "$MOCK_BIN/masscan"; /bin/chmod 700 "$MOCK_BIN/masscan";;
-Q) echo 'masscan 1.3.2';;
esac`)
			writeFailingPackageManagerMocks(t, bin)
			writeExecutable(t, bin, "sudo", `if [ "$1" = "-n" ]; then shift; fi; if [ "$1" = "-v" ]; then exit 0; fi; exec "$@"`)
			output, err := runInstaller(t, bin, "--with-masscan")
			if err != nil {
				t.Fatalf("pacman install failed: %v\n%s", err, output)
			}
			for _, want := range []string{"Detected distribution: arch (ID=" + tc.id, "Pacman preview for: masscan", "Masscan: Installed"} {
				if !strings.Contains(output, want) {
					t.Errorf("output missing %q:\n%s", want, output)
				}
			}
			before, err := os.ReadFile(log)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(before), "--sync --needed --noconfirm masscan") {
				t.Fatalf("expected pacman transaction: %s", before)
			}
			output, err = runInstaller(t, bin, "--with-masscan")
			if err != nil || !strings.Contains(output, "Masscan: Already installed") {
				t.Fatalf("existing dependency not reused: %v\n%s", err, output)
			}
			after, err := os.ReadFile(log)
			if err != nil {
				t.Fatal(err)
			}
			if string(after) != string(before)+"-Q masscan\n" {
				t.Fatalf("repeat install must only query the existing package: before=%q after=%q", before, after)
			}
		})
	}
}

func TestInstallerReauthenticatesExpiredSudoForLaterPacmanTransaction(t *testing.T) {
	bin := t.TempDir()
	home := t.TempDir()
	cargoHome := t.TempDir()
	state := filepath.Join(t.TempDir(), "sudo-checks")
	osRelease := filepath.Join(t.TempDir(), "arch-os-release")
	if err := os.WriteFile(osRelease, []byte("ID=arch\nID_LIKE=arch\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PWNFlow_OS_RELEASE", osRelease)
	t.Setenv("PWNFlow_ASSUME_YES", "1")
	t.Setenv("HOME", home)
	t.Setenv("CARGO_HOME", cargoHome)
	t.Setenv("TMPDIR", "")
	t.Setenv("SUDO_STATE", state)
	writeCargoPrerequisiteMocks(t, bin)
	writeAvailableSpaceMock(t, bin, ampleFreeSpaceKB)
	writeExecutable(t, bin, "cargo", `case "$1" in
--version) echo 'cargo 1.95.0';;
install) /bin/mkdir -p "$CARGO_HOME/bin"; printf '%s\n' '#!/bin/sh' 'if [ "$1" = "--help" ]; then exit 0; fi' > "$CARGO_HOME/bin/rusthound-ce"; /bin/chmod 700 "$CARGO_HOME/bin/rusthound-ce";;
esac`)
	writeExecutable(t, bin, "pacman", `case "$1" in
-Q) case "$2" in cyrus-sasl) [ -f "$SUDO_STATE.cyrus" ] && echo 'cyrus-sasl 2.1.28-4' || exit 1;; masscan) [ -f "$SUDO_STATE.masscan" ] && echo 'masscan 1.3.2-2' || exit 1;; *) echo "$2 1.0-1";; esac;;
-Sp) echo 'package preview';;
--sync) case "$*" in *masscan*) /bin/touch "$SUDO_STATE.masscan"; printf '%s\n' '#!/bin/sh' 'if [ "$1" = "--version" ]; then echo "masscan 1.3.2"; exit 0; fi; exit 1' > "$MOCK_BIN/masscan"; /bin/chmod 700 "$MOCK_BIN/masscan";; *) /bin/touch "$SUDO_STATE.cyrus";; esac;;
esac`)
	writeExecutable(t, bin, "sudo", `if [ "$1" = "-n" ]; then shift; if [ "$1" = "-v" ]; then count=0; [ -f "$SUDO_STATE" ] && read -r count < "$SUDO_STATE"; count=$((count + 1)); printf '%s\n' "$count" > "$SUDO_STATE"; case "$count" in 1|4) exit 0;; *) exit 1;; esac; fi; fi; if [ "$1" = "-v" ]; then exit 0; fi; exec "$@"`)
	t.Setenv("MOCK_BIN", bin)
	output, err := runInstaller(t, bin, "--with-rusthound-ce", "--with-masscan")
	if err != nil {
		t.Fatalf("installer did not recover from expired sudo credentials: %v\n%s", err, output)
	}
	for _, want := range []string{"sudo privilege expired during dependency installation; authenticate again.", "Masscan installed:", "Masscan: Installed"} {
		if !strings.Contains(output, want) {
			t.Errorf("output missing %q:\n%s", want, output)
		}
	}
}

func TestInstallerRejectsUnsupportedDistribution(t *testing.T) {
	for _, tc := range []struct{ name, release string }{
		{"ubuntu", "ID=ubuntu\nID_LIKE=debian\n"},
		{"unknown-arch", "ID=unknown\nID_LIKE=arch\n"},
		{"unknown-multiple-like", "ID=unknown\nID_LIKE=\"arch debian\"\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin := t.TempDir()
			osRelease := filepath.Join(t.TempDir(), "os-release")
			if err := os.WriteFile(osRelease, []byte(tc.release), 0600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PWNFlow_OS_RELEASE", osRelease)
			writeFailingPackageManagerMocks(t, bin)
			writeExecutable(t, bin, "pacman", `echo pacman-should-not-run >&2; exit 99`)
			output, err := runInstaller(t, bin, "--with-netexec")
			if err == nil || !strings.Contains(output, "Unsupported distribution (ID=") {
				t.Fatalf("unsupported OS not rejected: %v\n%s", err, output)
			}
			if strings.Contains(output, "should-not-run") {
				t.Fatalf("dependency operation on unsupported OS:\n%s", output)
			}
		})
	}
}

func TestInstallerInstallsMissingGoAndMakeThenVerifiesThem(t *testing.T) {
	bin := t.TempDir()
	installSCCMToolLayouts(t, bin)
	writeExecutable(t, bin, "nxc", mockNetExecListing()+`if [ "$1" = "--help" ]; then exit 0; fi; if [ "$1" = "--version" ]; then echo fake-nxc; exit 0; fi; exit 1`)
	writeExecutable(t, bin, "rusthound-ce", `if [ "$1" = "--help" ]; then exit 0; fi`)
	writeCertipyADCSMock(t, bin, "certipy-ad")
	writeExecutable(t, bin, "masscan", `if [ "$1" = "--version" ]; then echo 'masscan 1.3.2'; exit 0; fi; exit 1`)
	writeExecutable(t, bin, "dpkg-query", `printf '%s\n' 'install ok installed'`)
	writeFailingPackageManagerMocks(t, bin)
	t.Setenv("PWNFlow_ASSUME_YES", "1")
	writeExecutable(t, bin, "sudo", `if [ "$1" = "-n" ]; then shift; fi; if [ "$1" = "-v" ]; then exit 0; fi; if [ "$1" = "env" ]; then shift; exec /usr/bin/env "$@"; fi; exec "$@"`)
	writeExecutable(t, bin, "apt-get", `case " $* " in *" -s install "*) exit 0;; *" install -y "*) printf '%s\n' '#!/bin/sh' 'if [ "$1" = "version" ]; then echo "go version go1.24.1 linux/amd64"; exit 0; fi; exit 0' > "$MOCK_BIN/go"; printf '%s\n' '#!/bin/sh' 'if [ "$1" = "--version" ]; then echo "GNU Make 4.4"; exit 0; fi; exit 0' > "$MOCK_BIN/make"; /bin/chmod 700 "$MOCK_BIN/go" "$MOCK_BIN/make";; esac; exit 0`)
	t.Setenv("MOCK_BIN", bin)
	output, err := runInstaller(t, bin)
	if err != nil {
		t.Fatalf("mock prerequisite installation failed: %v\n%s", err, output)
	}
	for _, want := range []string{"Go: missing; installation required.", "Make: missing or unusable; installation required.", "APT simulation for: golang-go make", "Build prerequisites verified: Go 1.24, GNU Make 4.4."} {
		if !strings.Contains(output, want) {
			t.Errorf("output missing %q:\n%s", want, output)
		}
	}
}

func TestInstallerRejectsOldGoWithoutReplacingIt(t *testing.T) {
	bin := t.TempDir()
	installSCCMToolLayouts(t, bin)
	writeExecutable(t, bin, "go", `if [ "$1" = "version" ]; then echo 'go version go1.21.13 linux/amd64'; exit 0; fi`)
	writeExecutable(t, bin, "make", `if [ "$1" = "--version" ]; then echo 'GNU Make 4.4'; exit 0; fi`)
	writeExecutable(t, bin, "nxc", mockNetExecListing()+`if [ "$1" = "--help" ]; then exit 0; fi; if [ "$1" = "--version" ]; then echo fake-nxc; exit 0; fi; exit 1`)
	writeExecutable(t, bin, "rusthound-ce", `if [ "$1" = "--help" ]; then exit 0; fi`)
	writeCertipyADCSMock(t, bin, "certipy-ad")
	writeExecutable(t, bin, "dpkg-query", `printf '%s\n' 'install ok installed'`)
	writeFailingPackageManagerMocks(t, bin)
	output, err := runInstaller(t, bin)
	if err == nil || !strings.Contains(output, "Go 1.21 is installed but PwnFlow requires Go 1.23.0 or newer") {
		t.Fatalf("old Go was not rejected: err=%v\n%s", err, output)
	}
	if strings.Contains(output, "apt-should-not-run") {
		t.Fatalf("installer attempted to replace the existing Go toolchain:\n%s", output)
	}
}

func TestInstallerInstallsMissingPipxWithoutSystemPip(t *testing.T) {
	bin := t.TempDir()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("MOCK_BIN", bin)
	t.Setenv("PWNFlow_ASSUME_YES", "1")
	writeExecutable(t, bin, "python3", `if [ "$1" = "--version" ]; then echo 'Python 3.13.1'; exit 0; fi; if [ "$1" = "-m" ] && [ "$2" = "venv" ]; then exit 0; fi; exit 1`)
	writeFailingPackageManagerMocks(t, bin)
	writeExecutable(t, bin, "sudo", `if [ "$1" = "-n" ]; then shift; fi; if [ "$1" = "-v" ]; then exit 0; fi; if [ "$1" = "env" ]; then shift; exec /usr/bin/env "$@"; fi; exec "$@"`)
	writeExecutable(t, bin, "pipx-template", `if [ "$1" = "--version" ]; then echo 1.7.1; exit 0; fi; if [ "$1" = "install" ]; then /bin/mkdir -p "$HOME/.local/bin"; /bin/cp "$MOCK_BIN/mssqlrelay-template" "$HOME/.local/bin/mssqlrelay"; exit 0; fi; exit 1`)
	writeExecutable(t, bin, "mssqlrelay-template", `if [ "$1" = "--help" ]; then echo Microsoft MSSQL Relay; exit 0; fi; exit 1`)
	writeExecutable(t, bin, "apt-get", `case " $* " in *" -s install "*) exit 0;; *" install -y pipx "*) /bin/cp "$MOCK_BIN/pipx-template" "$MOCK_BIN/pipx";; esac; exit 0`)
	output, err := runInstaller(t, bin, "--with-mssqlrelay")
	if err != nil {
		t.Fatalf("mock pipx bootstrap failed: %v\n%s", err, output)
	}
	for _, want := range []string{"Python 3: already available", "pipx: missing or unusable", "APT simulation for: pipx", "mssqlrelay: Installed"} {
		if !strings.Contains(output, want) {
			t.Errorf("output missing %q:\n%s", want, output)
		}
	}
}

// BloodHound CE is the separate graph application for importing and viewing
// collected data. The installer must not install it, and the retired flags must
// fail loudly instead of silently doing nothing.
func TestInstallerRefusesRetiredBloodHoundFlagsWithoutInstalling(t *testing.T) {
	bin := t.TempDir()
	writeFailingPackageManagerMocks(t, bin)
	for _, flag := range []string{"--with-bloodhound-ce", "--with-bloodhound-python", "--with-bloodhound"} {
		t.Run(flag, func(t *testing.T) {
			stdout, stderr, err := runInstallerSplit(t, bin, flag)
			if err == nil {
				t.Fatalf("%s unexpectedly succeeded:\n%s", flag, stdout)
			}
			combined := stdout + stderr
			if !strings.Contains(combined, "no longer installs BloodHound CE") {
				t.Errorf("%s did not explain the retirement: %s", flag, combined)
			}
			for _, unwanted := range []string{"apt-should-not-run", "apt-cache-should-not-run", "pipx-should-not-run", "sudo-should-not-run"} {
				if strings.Contains(combined, unwanted) {
					t.Errorf("%s performed installation work: %s", flag, combined)
				}
			}
		})
	}
}

func TestInstallerNeverInstallsOrStartsBloodHound(t *testing.T) {
	bin := t.TempDir()
	writeBuildToolMocks(t, bin)
	installSCCMToolLayouts(t, bin)
	writeExecutable(t, bin, "nxc", mockNetExecListing()+`if [ "$1" = "--help" ]; then exit 0; fi`)
	writeExecutable(t, bin, "rusthound-ce", `if [ "$1" = "--help" ]; then exit 0; fi`)
	writeCertipyADCSMock(t, bin, "certipy-ad")
	writeExecutable(t, bin, "systemctl", `echo systemctl-should-not-run >&2; exit 99`)
	writeExecutable(t, bin, "apt-cache", `echo apt-cache-should-not-run >&2; exit 99`)
	writeFailingPackageManagerMocks(t, bin)

	stdout, _, err := runInstallerSplit(t, bin)
	if err != nil {
		t.Fatalf("default installer run failed: %v\n%s", err, stdout)
	}
	for _, unwanted := range []string{
		"systemctl-should-not-run",
		"apt-cache-should-not-run",
		"apt-should-not-run",
		"pipx-should-not-run",
	} {
		if strings.Contains(stdout, unwanted) {
			t.Errorf("installer performed unrelated work: %s", stdout)
		}
	}
	// The installer no longer narrates BloodHound at all: no application
	// messaging, no retired installer rows, and no summary entry. The mock
	// directory is named after this test, so it is normalised away first.
	narrated := strings.ReplaceAll(stdout, bin, "<mock>")
	narrated = strings.ReplaceAll(narrated, os.Getenv("PWNFLOW_TOOLS_DIR"), "<tools>")
	if strings.Contains(narrated, "BloodHound") {
		t.Errorf("installer still displays obsolete BloodHound messaging: %s", narrated)
	}
	for _, unwanted := range []string{"BloodHound CE:", "BloodHound CE Python", "bloodhound-ce"} {
		if strings.Contains(narrated, unwanted) {
			t.Errorf("installer still displays %q: %s", unwanted, narrated)
		}
	}
}

func TestInstallerAPTUsesScopedNoninteractiveEnvironmentAndLockTimeout(t *testing.T) {
	bin := t.TempDir()
	log := filepath.Join(t.TempDir(), "apt.log")
	writeExecutable(t, bin, "sudo", `if [ "$1" = "-n" ]; then shift; fi; if [ "$1" = "-v" ]; then exit 0; fi; if [ "$1" = "env" ]; then shift; exec /usr/bin/env "$@"; fi; exec "$@"`)
	writeExecutable(t, bin, "apt-get", "printf '%s\\n' \"$DEBIAN_FRONTEND|$NEEDRESTART_MODE|$*\" >> \""+log+"\"; case \" $* \" in *install*) printf '%s\\n' '#!/bin/sh' 'echo masscan; exit 0' > \""+filepath.Join(bin, "masscan")+"\"; /bin/chmod 700 \""+filepath.Join(bin, "masscan")+"\"; ;; esac; exit 0")
	writeExecutable(t, bin, "apt-cache", `exit 0`)
	oldPath := os.Getenv("PATH")
	t.Setenv("PWNFlow_ASSUME_YES", "1")
	os.Setenv("APT_LOG", log)
	os.Setenv("FAKE_BIN", bin)
	defer os.Setenv("PATH", oldPath)
	output, err := runInstaller(t, bin, "--with-masscan")
	if err != nil {
		t.Fatalf("mock APT install failed: %v\n%s", err, output)
	}
	contents, readErr := os.ReadFile(log)
	if readErr != nil {
		t.Fatalf("%v\ninstaller output: %s", readErr, output)
	}
	logText := string(contents)
	if !strings.Contains(logText, "noninteractive|l|") || !strings.Contains(logText, "DPkg::Lock::Timeout=30") {
		t.Fatalf("APT safety settings missing: %s", logText)
	}
}

func TestInstallerCargoOnlyDoesNotRequireSudo(t *testing.T) {
	bin := t.TempDir()
	writeExecutable(t, bin, "rusthound-ce", `if [ "$1" = "--help" ]; then exit 0; fi`)
	writeExecutable(t, bin, "sudo", `echo sudo-should-not-run >&2; exit 99`)
	output, err := runInstaller(t, bin, "--with-rusthound-ce")
	if err != nil || !strings.Contains(output, "RustHound-CE: Already installed") {
		t.Fatalf("Cargo-only existing dependency failed: err=%v\n%s", err, output)
	}
	if strings.Contains(output, "sudo-should-not-run") {
		t.Fatal("sudo was invoked for an already-installed user-level collector")
	}
}

// Kali does not put ~/.cargo/bin on PATH, so an existing RustHound-CE install
// must still be detected through CARGO_HOME/bin instead of being reinstalled.
func TestInstallerDetectsRustHoundInCargoBinWithoutRunningCargo(t *testing.T) {
	bin := t.TempDir()
	cargoHome := t.TempDir()
	marker := filepath.Join(t.TempDir(), "cargo-ran")
	t.Setenv("HOME", t.TempDir())
	t.Setenv("CARGO_HOME", cargoHome)
	t.Setenv("TMPDIR", "")
	t.Setenv("CARGO_RAN_MARKER", marker)
	writeExecutable(t, bin, "cargo", `case "$1" in
--version) echo 'cargo 1.95.0';;
install) : > "$CARGO_RAN_MARKER";;
esac`)
	writeExecutable(t, bin, "rustc", `echo 'rustc 1.95.0'; exit 0`)
	if err := os.MkdirAll(filepath.Join(cargoHome, "bin"), 0700); err != nil {
		t.Fatal(err)
	}
	writeExecutable(t, filepath.Join(cargoHome, "bin"), "rusthound-ce", `case "$1" in --help) exit 0;; --version) echo 'rusthound-ce 2.5.25';; esac`)

	output, err := runInstaller(t, bin, "--with-rusthound-ce")
	if err != nil {
		t.Fatalf("existing RustHound-CE was not accepted: %v\n%s", err, output)
	}
	if !strings.Contains(output, "RustHound-CE already installed and functional") {
		t.Errorf("installer did not report the existing installation: %s", output)
	}
	if !strings.Contains(output, "RustHound-CE: Already installed") {
		t.Errorf("summary did not record the existing installation: %s", output)
	}
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Error("installer ran cargo install for a functional existing RustHound-CE")
	}
}

func TestInstallerHelpDocumentsStandaloneDefaultAndFlags(t *testing.T) {
	output, err := runInstaller(t, t.TempDir(), "--help")
	if err != nil {
		t.Fatalf("help failed: %v", err)
	}
	for _, want := range []string{"--with-netexec", "--with-rusthound-ce", "--with-certipy"} {
		if !strings.Contains(output, want) {
			t.Errorf("help missing %s", want)
		}
	}
	for _, unwanted := range []string{"--with-bloodhound", "--with-sphunter", "SPHunter", "pipx"} {
		if strings.Contains(output, unwanted) {
			t.Errorf("help still advertises %s: %s", unwanted, output)
		}
	}
}

func TestInstallerRejectsRemovedSPHunterSelector(t *testing.T) {
	output, err := runInstaller(t, t.TempDir(), "--with-sphunter")
	if err == nil || !strings.Contains(output, "Unknown option: --with-sphunter") {
		t.Fatalf("removed SPHunter selector was not rejected: err=%v\n%s", err, output)
	}
}

// Cargo installs build under TMPDIR. Kali's /tmp is a small tmpfs, so the
// installer must use a disk-backed cache directory when the operator has not
// chosen one, and must hand that directory to Cargo.
func TestInstallerUsesDiskBackedCargoBuildDirectory(t *testing.T) {
	bin := t.TempDir()
	cargoHome := t.TempDir()
	home := t.TempDir()
	tmpLog := filepath.Join(t.TempDir(), "tmpdir.log")
	t.Setenv("HOME", home)
	t.Setenv("CARGO_HOME", cargoHome)
	t.Setenv("TMPDIR", "")
	t.Setenv("CARGO_TMP_LOG", tmpLog)
	writeExecutable(t, bin, "cargo", `case "$1" in
--version) echo 'cargo 1.95.0';;
install) printf '%s\n' "$TMPDIR" > "$CARGO_TMP_LOG"; /bin/mkdir -p "$CARGO_HOME/bin"; printf '%s\n' '#!/bin/sh' 'case "$1" in --help) echo rusthound-help;; --version) echo rusthound-ce 2.5.25;; esac' > "$CARGO_HOME/bin/rusthound-ce"; /bin/chmod 700 "$CARGO_HOME/bin/rusthound-ce";;
esac`)
	writeCargoPrerequisiteMocks(t, bin)
	writeFailingPackageManagerMocks(t, bin)

	output, err := runInstaller(t, bin, "--with-rusthound-ce")
	if err != nil {
		t.Fatalf("RustHound mock installation failed: %v\n%s", err, output)
	}
	wantDirectory := filepath.Join(home, ".cache", "pwnflow", "cargo-tmp")
	if recorded := readLoggedTMPDIR(t, tmpLog); recorded != wantDirectory {
		t.Errorf("Cargo ran with TMPDIR=%q, want %q", recorded, wantDirectory)
	}
	for _, want := range []string{
		"Cargo build directory: " + wantDirectory,
		"Installing missing RustHound-CE with Cargo.",
		"RustHound-CE installed and functional at " + filepath.Join(cargoHome, "bin", "rusthound-ce"),
		"RustHound-CE: Installed",
		"Cargo: Already installed",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("output missing %q: %s", want, output)
		}
	}
	if strings.Contains(output, "apt-should-not-run") {
		t.Errorf("installer ran APT although every prerequisite was present: %s", output)
	}
}

func TestInstallerRespectsExplicitTMPDIR(t *testing.T) {
	bin := t.TempDir()
	cargoHome := t.TempDir()
	chosen := t.TempDir()
	tmpLog := filepath.Join(t.TempDir(), "tmpdir.log")
	t.Setenv("HOME", t.TempDir())
	t.Setenv("CARGO_HOME", cargoHome)
	t.Setenv("TMPDIR", chosen)
	t.Setenv("CARGO_TMP_LOG", tmpLog)
	writeExecutable(t, bin, "cargo", `case "$1" in
--version) echo 'cargo 1.95.0';;
install) printf '%s\n' "$TMPDIR" > "$CARGO_TMP_LOG"; /bin/mkdir -p "$CARGO_HOME/bin"; printf '%s\n' '#!/bin/sh' 'case "$1" in --help) exit 0;; esac' > "$CARGO_HOME/bin/rusthound-ce"; /bin/chmod 700 "$CARGO_HOME/bin/rusthound-ce";;
esac`)
	writeCargoPrerequisiteMocks(t, bin)

	output, err := runInstaller(t, bin, "--with-rusthound-ce")
	if err != nil {
		t.Fatalf("RustHound mock installation failed: %v\n%s", err, output)
	}
	if recorded := readLoggedTMPDIR(t, tmpLog); recorded != chosen {
		t.Errorf("operator TMPDIR was replaced: Cargo saw %q, want %q", recorded, chosen)
	}
	if !strings.Contains(output, "Cargo build directory: "+chosen) {
		t.Errorf("output did not report the operator TMPDIR: %s", output)
	}
}

func TestInstallerReportsInsufficientCargoBuildSpaceWithoutRunningCargo(t *testing.T) {
	bin := t.TempDir()
	marker := filepath.Join(t.TempDir(), "cargo-ran")
	t.Setenv("HOME", t.TempDir())
	t.Setenv("CARGO_HOME", t.TempDir())
	t.Setenv("TMPDIR", "")
	t.Setenv("CARGO_RAN_MARKER", marker)
	writeExecutable(t, bin, "cargo", `case "$1" in
--version) echo 'cargo 1.95.0';;
install) : > "$CARGO_RAN_MARKER";;
esac`)
	writeExecutable(t, bin, "rustc", `echo 'rustc 1.95.0'; exit 0`)
	for _, name := range []string{"cc", "clang", "pkg-config", "gcc"} {
		writeExecutable(t, bin, name, `exit 0`)
	}
	writeExecutable(t, bin, "dpkg-query", `printf '%s\n' 'install ok installed'`)
	writeExecutable(t, bin, "grep", `exec /usr/bin/grep "$@"`)
	writeExecutable(t, bin, "mkdir", `exec /usr/bin/mkdir "$@"`)
	writeAvailableSpaceMock(t, bin, insufficientFreeSpaceKB)

	stdout, _, err := runInstallerSplit(t, bin, "--with-rusthound-ce")
	if err == nil {
		t.Fatalf("installer ran with an undersized build directory:\n%s", stdout)
	}
	for _, want := range []string{
		"needs at least 2048 MiB",
		"RustHound-CE: Failed (no usable Cargo build directory)",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout must explain the build directory problem; missing %q\n%s", want, stdout)
		}
	}
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Error("installer invoked cargo without a usable build directory")
	}
}

// Regression test: the installer reported "RustHound-CE: Failed" in its summary
// (stdout) while every diagnostic, including cargo's own error and the exit
// status, went to stderr. Any stdout-only view - a log, a pipe, a captured run -
// therefore showed a failure with no explanation, which is exactly what the
// operator observed on Kali.
func TestInstallerRustHoundCargoFailureIsExplainedOnStdout(t *testing.T) {
	bin := t.TempDir()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("CARGO_HOME", t.TempDir())
	t.Setenv("TMPDIR", "")
	writeExecutable(t, bin, "cargo", `case "$1" in
--version) echo 'cargo 1.95.0';;
install) echo 'error: No space left on device (os error 28)' >&2; exit 101;;
esac`)
	writeCargoPrerequisiteMocks(t, bin)

	stdout, stderr, err := runInstallerSplit(t, bin, "--with-rusthound-ce")
	if err == nil {
		t.Fatalf("failed Cargo install unexpectedly succeeded:\n%s", stdout)
	}
	for _, want := range []string{
		"Installing missing RustHound-CE with Cargo.",
		"RustHound-CE Cargo installation failed (exit 101)",
		"RustHound-CE: Failed (cargo install exit 101)",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout must explain the failure on its own; missing %q\nstdout:\n%s\nstderr:\n%s", want, stdout, stderr)
		}
	}
	if !strings.Contains(stderr, "error: No space left on device (os error 28)") {
		t.Errorf("raw Cargo output must be preserved on stderr, got:\n%s", stderr)
	}
	if strings.Contains(stdout, "No space left on device") {
		t.Errorf("installer narration must not duplicate raw Cargo output on stdout:\n%s", stdout)
	}
}

func TestInstallerRustHoundCargoFailureShowsExitStatus(t *testing.T) {
	bin := t.TempDir()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("CARGO_HOME", t.TempDir())
	t.Setenv("TMPDIR", "")
	writeExecutable(t, bin, "cargo", `case "$1" in
--version) echo 'cargo 1.95.0';;
install) echo 'error: libclang development files not found' >&2; exit 42;;
esac`)
	writeCargoPrerequisiteMocks(t, bin)

	output, err := runInstaller(t, bin, "--with-rusthound-ce")
	if err == nil {
		t.Fatalf("failed Cargo install unexpectedly succeeded: %s", output)
	}
	for _, want := range []string{
		"error: libclang development files not found",
		"RustHound-CE Cargo installation failed (exit 42)",
		"RustHound-CE: Failed",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("failure output missing %q: %s", want, output)
		}
	}
}

// The summary must let an operator tell a Cargo failure apart from a
// post-install verification failure, and the explanation must be on stdout.
func TestInstallerRustHoundVerificationFailureDiffersFromCargoFailure(t *testing.T) {
	bin := t.TempDir()
	cargoHome := t.TempDir()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("CARGO_HOME", cargoHome)
	t.Setenv("TMPDIR", "")
	writeExecutable(t, bin, "cargo", `case "$1" in
--version) echo 'cargo 1.95.0';;
install) echo 'Installed rusthound-ce';;
esac`)
	writeCargoPrerequisiteMocks(t, bin)

	stdout, _, err := runInstallerSplit(t, bin, "--with-rusthound-ce")
	if err == nil {
		t.Fatalf("unverified Cargo install unexpectedly succeeded:\n%s", stdout)
	}
	want := "RustHound-CE: Failed (cargo succeeded but rusthound-ce was not found in " + filepath.Join(cargoHome, "bin") + ")"
	if !strings.Contains(stdout, want) {
		t.Errorf("stdout missing %q:\n%s", want, stdout)
	}
	if strings.Contains(stdout, "cargo install exit") {
		t.Errorf("post-install verification failure must not be reported as a Cargo failure:\n%s", stdout)
	}
}

func TestInstallerRustHoundAddsOnlyMissingDocumentedPrerequisites(t *testing.T) {
	bin := t.TempDir()
	cargoHome := t.TempDir()
	log := filepath.Join(t.TempDir(), "apt.log")
	t.Setenv("HOME", t.TempDir())
	t.Setenv("CARGO_HOME", cargoHome)
	t.Setenv("TMPDIR", "")
	t.Setenv("PWNFlow_ASSUME_YES", "1")
	writeExecutable(t, bin, "cargo", `case "$1" in
--version) echo 'cargo 1.95.0';;
install) /bin/mkdir -p "$CARGO_HOME/bin"; printf '%s\n' '#!/bin/sh' 'exit 0' > "$CARGO_HOME/bin/rusthound-ce"; /bin/chmod 700 "$CARGO_HOME/bin/rusthound-ce";;
esac`)
	writeExecutable(t, bin, "rustc", `echo 'rustc 1.95.0'; exit 0`)
	for _, name := range []string{"cc", "clang", "pkg-config", "gcc"} {
		writeExecutable(t, bin, name, `exit 0`)
	}
	writeExecutable(t, bin, "grep", `exec /usr/bin/grep "$@"`)
	writeExecutable(t, bin, "mkdir", `exec /usr/bin/mkdir "$@"`)
	writeAvailableSpaceMock(t, bin, ampleFreeSpaceKB)
	writeExecutable(t, bin, "dpkg-query", `case "$3" in libclang-dev|libkrb5-dev) exit 1;; *) printf '%s\n' 'install ok installed';; esac`)
	writeExecutable(t, bin, "sudo", `if [ "$1" = "-n" ]; then shift; fi; if [ "$1" = "-v" ]; then exit 0; fi; if [ "$1" = "env" ]; then shift; exec /usr/bin/env "$@"; fi; exec "$@"`)
	writeExecutable(t, bin, "apt-get", "printf '%s\\n' \"$*\" >> \""+log+"\"; exit 0")

	output, err := runInstaller(t, bin, "--with-rusthound-ce")
	if err != nil {
		t.Fatalf("prerequisite mock failed: %v\n%s", err, output)
	}
	contents, readErr := os.ReadFile(log)
	if readErr != nil {
		t.Fatal(readErr)
	}
	logText := string(contents)
	for _, want := range []string{"libclang-dev", "libkrb5-dev"} {
		if !strings.Contains(logText, want) {
			t.Errorf("missing prerequisite %q was not sent to APT: %s", want, logText)
		}
	}
	if strings.Contains(logText, "libssl-dev") || strings.Contains(logText, "libgssapi-krb5-2") || strings.Contains(logText, "libsasl2-modules-gssapi-mit") {
		t.Errorf("already installed prerequisites were unnecessarily selected: %s", logText)
	}
	if strings.Contains(logText, "bloodhound") || strings.Contains(logText, "pipx") {
		t.Errorf("BloodHound components must never be installed: %s", logText)
	}
}

// A functional AD CS Certipy, whatever name it is exposed as, must be reused
// instead of sending APT after a package that is already configured.
func TestInstallerReusesExistingCertipyWithoutAPT(t *testing.T) {
	for _, name := range []string{"certipy-ad", "certipy"} {
		t.Run(name, func(t *testing.T) {
			bin := t.TempDir()
			writeCertipyADCSMock(t, bin, name)
			writeFailingPackageManagerMocks(t, bin)

			output, err := runInstaller(t, bin, "--with-certipy")
			if err != nil {
				t.Fatalf("existing Certipy was not accepted: %v\n%s", err, output)
			}
			if !strings.Contains(output, "Certipy already installed and functional") {
				t.Errorf("existing Certipy was not reported: %s", output)
			}
			// Certipy reports its banner on stderr, so the installer has to read
			// both streams to name the version it accepted.
			if !strings.Contains(output, "Certipy v5.1.0") {
				t.Errorf("the accepted Certipy version was not reported: %s", output)
			}
			if !strings.Contains(output, "Certipy: Already installed") {
				t.Errorf("summary did not record the existing installation: %s", output)
			}
			for _, unwanted := range []string{"apt-should-not-run", "sudo-should-not-run", "pipx-should-not-run"} {
				if strings.Contains(output, unwanted) {
					t.Errorf("installer performed installation work for an existing Certipy: %s", output)
				}
			}
		})
	}
}

// A different program that happens to be called certipy must not be treated as
// the AD CS tool, and must not stop the supported package from being installed.
func TestInstallerRejectsUnrelatedCertipyAndInstallsTheADCSPackage(t *testing.T) {
	bin := t.TempDir()
	log := filepath.Join(t.TempDir(), "apt.log")
	writeUnrelatedCertipyMock(t, bin, "certipy")
	writeExecutable(t, bin, "sudo", `if [ "$1" = "-n" ]; then shift; fi; if [ "$1" = "-v" ]; then exit 0; fi; if [ "$1" = "env" ]; then shift; exec /usr/bin/env "$@"; fi; exec "$@"`)
	writeExecutable(t, bin, "apt-get", `printf '%s\n' "$*" >> "$APT_LOG"; case " $* " in
*" install "*) `+certipyPackageBody+` ;;
esac; exit 0`)
	t.Setenv("PWNFlow_ASSUME_YES", "1")
	t.Setenv("APT_LOG", log)
	t.Setenv("FAKE_BIN", bin)

	output, err := runInstaller(t, bin, "--with-certipy")
	if err != nil {
		t.Fatalf("Certipy installation failed: %v\n%s", err, output)
	}
	contents, readErr := os.ReadFile(log)
	if readErr != nil {
		t.Fatalf("%v\ninstaller output: %s", readErr, output)
	}
	logText := string(contents)
	if !strings.Contains(logText, "certipy-ad") {
		t.Errorf("the certipy-ad package was not requested: %s", logText)
	}
	if strings.Contains(output, "certipy 0.1") {
		t.Errorf("the unrelated certipy was accepted as AD CS Certipy: %s", output)
	}
	if !strings.Contains(output, "Installing missing Certipy (AD CS) from the Kali APT repository.") {
		t.Errorf("installer did not explain the installation: %s", output)
	}
	if !strings.Contains(output, "Certipy: Installed") {
		t.Errorf("summary did not record the installation: %s", output)
	}
}

// certipyPackageBody stands in for the package manager installing the Certipy
// package: it places the expected executable next to the mocks.
const certipyPackageBody = `printf '%s\n' \
'#!/bin/sh' \
'case "$1" in' \
'--version) echo "Certipy v5.1.0 - by Oliver Lyak (ly4k)" >&2 ;;' \
'--help) echo "Active Directory Certificate Services enumeration and abuse"; echo "    find                Enumerate AD CS" ;;' \
'find) echo "Discover and analyze Active Directory Certificate Services components."; echo "-dc-only -dc-ip -u -p -ldap-scheme -ldap-port -json -text -output -enabled -vulnerable" ;;' \
'*) exit 1 ;;' \
'esac' > "$FAKE_BIN/certipy-ad"
/bin/chmod 700 "$FAKE_BIN/certipy-ad"`

// An APT transaction still needs the operator's explicit approval: without it the
// simulation runs, the installation does not.
func TestInstallerCertipyInstallRequiresApproval(t *testing.T) {
	bin := t.TempDir()
	log := filepath.Join(t.TempDir(), "apt.log")
	writeExecutable(t, bin, "sudo", `if [ "$1" = "-n" ]; then shift; fi; if [ "$1" = "-v" ]; then exit 0; fi; if [ "$1" = "env" ]; then shift; exec /usr/bin/env "$@"; fi; exec "$@"`)
	writeExecutable(t, bin, "apt-get", `printf '%s\n' "$*" >> "$APT_LOG"; exit 0`)
	t.Setenv("PWNFlow_ASSUME_YES", "")
	t.Setenv("APT_LOG", log)

	stdout, stderr, err := runInstallerSplit(t, bin, "--with-certipy")
	if err == nil {
		t.Fatalf("the installer applied an unapproved transaction:\n%s", stdout)
	}
	if !strings.Contains(stdout+stderr, "APT transaction cancelled") {
		t.Errorf("the cancellation was not reported: %s%s", stdout, stderr)
	}
	contents, readErr := os.ReadFile(log)
	if readErr != nil {
		t.Fatalf("%v\ninstaller output: %s", readErr, stdout)
	}
	if strings.Contains(string(contents), "install -y") {
		t.Errorf("an installation ran without operator approval: %s", contents)
	}
	if !strings.Contains(stdout, "APT simulation for: certipy-ad") {
		t.Errorf("the transaction was not simulated before approval: %s", contents)
	}
	if !strings.Contains(stdout, "Certipy: Failed") {
		t.Errorf("summary did not record the cancelled installation: %s", stdout)
	}
}

// Selective installation stays selective: a tool that was not requested is
// reported as skipped and is not touched.
func TestInstallerSkipsCertipyUnlessRequested(t *testing.T) {
	bin := t.TempDir()
	mockNetExecUpstream(t, bin, true)
	writeExecutable(t, bin, "nxc", mockNetExecListing()+`if [ "$1" = "--help" ]; then exit 0; fi`)
	writeFailingPackageManagerMocks(t, bin)
	output, err := runInstaller(t, bin, "--with-netexec")
	if err != nil {
		t.Fatalf("selective installation failed: %v\n%s", err, output)
	}
	if !strings.Contains(output, "Certipy: Skipped") {
		t.Errorf("unselected Certipy was not reported as skipped: %s", output)
	}
	for _, unwanted := range []string{"apt-should-not-run", "sudo-should-not-run"} {
		if strings.Contains(output, unwanted) {
			t.Errorf("unselected Certipy still performed installation work: %s", output)
		}
	}
}

// pr11Head is the pull/11 revision the installer fixtures record. It is the commit
// upstream published for that pull request.
const pr11Head = "8ca8a7905c3aec98b9b1e610c03688cbd361ddb0"

// writeSCCMToolMocks provides the git, python3, mkdir, and chmod stand-ins the SCCM
// installation paths use, and records every call so a test can assert both what was
// run and what was deliberately not run. Nothing contacts a network.
func writeSCCMToolMocks(t *testing.T, bin, log string) {
	t.Helper()
	writeExecutable(t, bin, "mkdir", `exec /usr/bin/mkdir "$@"`)
	writeExecutable(t, bin, "chmod", `exec /bin/chmod "$@"`)
	writeExecutable(t, bin, "dirname", `exec /usr/bin/dirname "$@"`)
	writeExecutable(t, bin, "git", `printf '%s\n' "git $*" >> "`+log+`"
case "$1" in
clone)
  /usr/bin/mkdir -p "$3/.git"
  printf '%s\n' 'requirements' > "$3/requirements.txt"
  printf '%s\n' '# entry script' > "$3/sccmhunter.py"
  printf '%s\n' '# entry script' > "$3/pxethief.py"
  printf '%s\n' '[GENERAL SETTINGS]' > "$3/settings.ini"
  ;;
esac
case "$*" in
*"rev-parse HEAD"*) echo "$FAKE_PR_HEAD" ;;
esac
exit 0`)
	writeExecutable(t, bin, "python3", `printf '%s\n' "python3 $*" >> "`+log+`"
if [ "$1" = "-m" ] && [ "$2" = "venv" ]; then
  # $3 is the environment directory itself: <root>/.venv
  /usr/bin/mkdir -p "$3/bin"
  printf '%s\n' '#!/bin/sh' 'case "$2" in' '--help) echo "Commands:"; echo "  find  Enumerate LDAP for SCCM assets."; echo "  show  Show and/or recon table results."; exit 0 ;;' 'find) if [ "$3" = "--help" ]; then echo "-u -p -d -dc-ip -ldaps"; exit 0; fi; exit 0 ;;' 'esac' 'exit 0' > "$3/bin/python3"
  printf '%s\n' '#!/bin/sh' 'echo "pip3 $*" >> "`+log+`"' 'exit 0' > "$3/bin/pip3"
  /bin/chmod 700 "$3/bin/python3" "$3/bin/pip3"
fi
exit 0`)
}

// createCheckoutLayout lays out a checkout exactly as the installer leaves it: a
// git checkout, its entry script and requirements, and a working environment.
func createCheckoutLayout(t *testing.T, root, script, recordedRevision string) {
	t.Helper()
	for _, directory := range []string{filepath.Join(root, ".venv", "bin"), filepath.Join(root, ".git")} {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeExecutable(t, filepath.Join(root, ".venv", "bin"), "python3", `case "$2" in
--help) echo "Commands:"; echo "  find  Enumerate LDAP for SCCM assets."; echo "  show  Show and/or recon table results."; exit 0 ;;
find) if [ "$3" = "--help" ]; then echo "-u -p -d -dc-ip -ldaps"; exit 0; fi; exit 0 ;;
esac
exit 0`)
	files := map[string]string{script: "# entry script\n", "requirements.txt": "scapy\n", "settings.ini": "auto_exploit_blank_password = 0\n"}
	if recordedRevision != "" {
		files[".pwnflow-pr11"] = recordedRevision + "\n"
	}
	for name, contents := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(contents), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// A fresh installation clones both tools into their own checkouts, builds each
// virtual environment, and pins PXEThief to the pull/11 revision rather than the
// default branch.
func TestInstallerInstallsSCCMToolsFromTheirExactSources(t *testing.T) {
	bin := t.TempDir()
	log := filepath.Join(t.TempDir(), "calls.log")
	toolsRoot := t.TempDir()
	t.Setenv("PWNFLOW_TOOLS_DIR", toolsRoot)
	t.Setenv("FAKE_PR_HEAD", pr11Head)
	writeSCCMToolMocks(t, bin, log)
	writeFailingPackageManagerMocks(t, bin)

	output, err := runInstaller(t, bin, "--with-sccmhunter", "--with-pxethief")
	if err != nil {
		t.Fatalf("SCCM tool installation failed: %v\n%s", err, output)
	}
	sccmRoot := filepath.Join(toolsRoot, "sccmhunter")
	pxeRoot := filepath.Join(toolsRoot, "PXEThief")
	calls, readErr := os.ReadFile(log)
	if readErr != nil {
		t.Fatalf("no tool calls were recorded: %v", readErr)
	}
	recorded := string(calls)
	for _, want := range []string{
		"clone https://github.com/garrettfoster13/sccmhunter.git " + sccmRoot,
		"clone https://github.com/MWR-CyberSec/PXEThief.git " + pxeRoot,
		"-C " + pxeRoot + " fetch origin pull/11/head:pr-11",
		"-C " + pxeRoot + " checkout pr-11",
		"python3 -m venv " + filepath.Join(sccmRoot, ".venv"),
		"python3 -m venv " + filepath.Join(pxeRoot, ".venv"),
		"pip3 install -r " + filepath.Join(sccmRoot, "requirements.txt"),
		"pip3 install -r " + filepath.Join(pxeRoot, "requirements.txt"),
	} {
		if !strings.Contains(recorded, want) {
			t.Errorf("expected call %q is missing:\n%s", want, recorded)
		}
	}
	for _, forbidden := range []string{"checkout main", "checkout master", "checkout origin/HEAD"} {
		if strings.Contains(recorded, forbidden) {
			t.Errorf("a default branch was made the operational version (%q):\n%s", forbidden, recorded)
		}
	}
	marker, markerErr := os.ReadFile(filepath.Join(pxeRoot, ".pwnflow-pr11"))
	if markerErr != nil || strings.TrimSpace(string(marker)) != pr11Head {
		t.Errorf("the verified pull/11 revision was not recorded: %q %v", string(marker), markerErr)
	}
	for _, want := range []string{"SCCMhunter: Installed", "PXEThief: Installed"} {
		if !strings.Contains(output, want) {
			t.Errorf("the summary is missing %q: %s", want, output)
		}
	}
	for _, unwanted := range []string{"apt-should-not-run", "sudo-should-not-run"} {
		if strings.Contains(output, unwanted) {
			t.Errorf("the SCCM tools were installed through the system package manager: %s", output)
		}
	}
}

// A verified installation is reused: nothing is cloned, fetched, or installed
// again, and the environment is left alone.
func TestInstallerReusesVerifiedSCCMInstallations(t *testing.T) {
	bin := t.TempDir()
	log := filepath.Join(t.TempDir(), "calls.log")
	toolsRoot := t.TempDir()
	t.Setenv("PWNFLOW_TOOLS_DIR", toolsRoot)
	t.Setenv("FAKE_PR_HEAD", pr11Head)
	writeSCCMToolMocks(t, bin, log)
	writeFailingPackageManagerMocks(t, bin)
	createCheckoutLayout(t, filepath.Join(toolsRoot, "sccmhunter"), "sccmhunter.py", pr11Head)
	createCheckoutLayout(t, filepath.Join(toolsRoot, "PXEThief"), "pxethief.py", pr11Head)

	output, err := runInstaller(t, bin, "--with-sccmhunter", "--with-pxethief")
	if err != nil {
		t.Fatalf("existing SCCM tools were not reused: %v\n%s", err, output)
	}
	for _, want := range []string{"SCCMhunter already installed and functional", "PXEThief already installed at the required revision", "SCCMhunter: Already installed", "PXEThief: Already installed"} {
		if !strings.Contains(output, want) {
			t.Errorf("output is missing %q: %s", want, output)
		}
	}
	calls, _ := os.ReadFile(log)
	for _, forbidden := range []string{"clone", "fetch", "checkout", "venv", "pip3 install"} {
		if strings.Contains(string(calls), forbidden) {
			t.Errorf("a working installation was touched (%q):\n%s", forbidden, calls)
		}
	}
}

// When the pull request cannot be fetched the installer reports the git error and
// leaves the working SCCMhunter installation alone.
func TestInstallerKeepsWorkingSCCMHunterWhenPullRequestFetchFails(t *testing.T) {
	bin := t.TempDir()
	log := filepath.Join(t.TempDir(), "calls.log")
	toolsRoot := t.TempDir()
	t.Setenv("PWNFLOW_TOOLS_DIR", toolsRoot)
	writeExecutable(t, bin, "mkdir", `exec /usr/bin/mkdir "$@"`)
	writeExecutable(t, bin, "chmod", `exec /bin/chmod "$@"`)
	writeExecutable(t, bin, "dirname", `exec /usr/bin/dirname "$@"`)
	writeExecutable(t, bin, "git", `printf '%s\n' "git $*" >> "`+log+`"
case "$*" in
*" fetch "*) echo "fatal: couldn't find remote ref pull/11/head" >&2; exit 128 ;;
esac
exit 0`)
	writeFailingPackageManagerMocks(t, bin)
	createCheckoutLayout(t, filepath.Join(toolsRoot, "sccmhunter"), "sccmhunter.py", "")
	// The PXEThief checkout exists but is on another revision, so the installer has
	// to fetch pull/11 to make it operational.
	createCheckoutLayout(t, filepath.Join(toolsRoot, "PXEThief"), "pxethief.py", "0123456789abcdef0123456789abcdef01234567")

	stdout, stderr, err := runInstallerSplit(t, bin, "--with-sccmhunter", "--with-pxethief")
	if err == nil {
		t.Fatalf("a failed pull/11 fetch was reported as success:\n%s", stdout)
	}
	if !strings.Contains(stderr, "couldn't find remote ref") {
		t.Errorf("the actual git error was not reported: %s", stderr)
	}
	if !strings.Contains(stdout, "SCCMhunter: Already installed") {
		t.Errorf("a working SCCMhunter installation was not preserved: %s", stdout)
	}
	if !strings.Contains(stdout, "PXEThief: Failed (pull/11 could not be fetched)") {
		t.Errorf("the failure was not recorded accurately: %s", stdout)
	}
	calls, _ := os.ReadFile(log)
	if strings.Contains(string(calls), "pip3 install") || strings.Contains(string(calls), "checkout ") {
		t.Errorf("the installer substituted another revision or reinstalled a working tool:\n%s", calls)
	}
}

// A checkout on another revision, or one whose environment is damaged, is
// diagnosed rather than assumed to work.
func TestInstallerDiagnosesDamagedPXEThiefCheckout(t *testing.T) {
	bin := t.TempDir()
	toolsRoot := t.TempDir()
	t.Setenv("PWNFLOW_TOOLS_DIR", toolsRoot)
	writeExecutable(t, bin, "chmod", `exec /bin/chmod "$@"`)
	writeExecutable(t, bin, "dirname", `exec /usr/bin/dirname "$@"`)
	writeExecutable(t, bin, "git", `case "$*" in
*"rev-parse HEAD"*) echo "0123456789abcdef0123456789abcdef01234567" ;;
*fetch*) echo "fatal: couldn't find remote ref pull/11/head" >&2; exit 128 ;;
esac
exit 0`)
	writeFailingPackageManagerMocks(t, bin)
	if err := os.MkdirAll(filepath.Join(toolsRoot, "PXEThief", ".venv", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeExecutable(t, filepath.Join(toolsRoot, "PXEThief", ".venv", "bin"), "python3", `exit 0`)
	if err := os.WriteFile(filepath.Join(toolsRoot, "PXEThief", "pxethief.py"), []byte("# entry\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(toolsRoot, "PXEThief", ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(toolsRoot, "PXEThief", ".pwnflow-pr11"), []byte("8ca8a7905c3aec98b9b1e610c03688cbd361ddb0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, err := runInstallerSplit(t, bin, "--with-pxethief")
	if err == nil {
		t.Fatalf("a checkout on another revision was accepted:\n%s", stdout)
	}
	if !strings.Contains(stderr, "couldn't find remote ref") {
		t.Errorf("the actual git error was not reported: %s", stderr)
	}
	if !strings.Contains(stdout, "PXEThief: Failed (pull/11 could not be fetched)") {
		t.Errorf("the failure was not recorded accurately: %s", stdout)
	}
}

// The default invocation manages the SCCM tools too, and an unselected tool is
// reported as skipped without installation work.
func TestInstallerSCCMToolSelection(t *testing.T) {
	bin := t.TempDir()
	installSCCMToolLayouts(t, bin)
	writeFailingPackageManagerMocks(t, bin)
	output, err := runInstaller(t, bin, "--help")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"--with-sccmhunter", "--with-pxethief"} {
		if !strings.Contains(output, want) {
			t.Errorf("help missing %s: %s", want, output)
		}
	}
	skipped, err := runInstaller(t, bin, "--with-netexec")
	if err == nil {
		// nxc is absent in this mock set, so a failure is expected; what matters is
		// that the SCCM tools were not touched.
		_ = skipped
	}
	if strings.Contains(skipped, "SCCMhunter: Installed") || strings.Contains(skipped, "PXEThief: Installed") {
		t.Errorf("unselected SCCM tools were installed: %s", skipped)
	}
	if !strings.Contains(skipped, "SCCMhunter: Skipped") || !strings.Contains(skipped, "PXEThief: Skipped") {
		t.Errorf("unselected SCCM tools were not reported as skipped: %s", skipped)
	}
}

// The installer and the runtime validate the same thing: a checkout that runs but
// does not document the find options is reported, not called functional.
func TestInstallerRejectsSCCMHunterWithoutTheFindWorkflow(t *testing.T) {
	bin := t.TempDir()
	toolsRoot := t.TempDir()
	t.Setenv("PWNFLOW_TOOLS_DIR", toolsRoot)
	writeExecutable(t, bin, "chmod", `exec /bin/chmod "$@"`)
	writeExecutable(t, bin, "dirname", `exec /usr/bin/dirname "$@"`)
	writeFailingPackageManagerMocks(t, bin)
	root := filepath.Join(toolsRoot, "sccmhunter")
	if err := os.MkdirAll(filepath.Join(root, ".venv", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	// The tool runs, but its find subcommand no longer documents -ldaps.
	writeExecutable(t, filepath.Join(root, ".venv", "bin"), "python3", `case "$2" in
--help) echo "Commands:"; echo "  find"; echo "  show"; exit 0 ;;
find) if [ "$3" = "--help" ]; then echo "-u -p -d -dc-ip"; exit 0; fi; exit 0 ;;
esac
exit 0`)
	if err := os.WriteFile(filepath.Join(root, "sccmhunter.py"), []byte("# entry\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, err := runInstallerSplit(t, bin, "--with-sccmhunter")
	if err == nil {
		t.Fatalf("a checkout without the find workflow was called functional:\n%s", stdout)
	}
	if !strings.Contains(stdout+stderr, "does not document the find options") {
		t.Errorf("the mismatch was not explained: %s%s", stdout, stderr)
	}
	if !strings.Contains(stdout, "SCCMhunter: Failed") {
		t.Errorf("the summary does not record the failure: %s", stdout)
	}
}

func TestInstallerContinuesSpecialistAttemptsAfterMSSQLRelayFailure(t *testing.T) {
	bin := t.TempDir()
	t.Setenv("HOME", t.TempDir())
	logPath := filepath.Join(t.TempDir(), "pipx.log")
	writeExecutable(t, bin, "python3", `if [ "$1" = "--version" ]; then echo 'Python 3.13.1'; exit 0; fi; if [ "$1" = "-m" ] && [ "$2" = "venv" ]; then exit 0; fi; exit 1`)
	writeExecutable(t, bin, "pipx", fmt.Sprintf(`if [ "$1" = "--version" ]; then echo '1.7.1'; exit 0; fi; echo "$*" >> %q; exit 42`, logPath))
	output, _, err := runInstallerSplit(t, bin, "--with-mssqlrelay", "--with-mssqlpwner", "--with-gpoparser", "--with-ghostspn")
	if err == nil {
		t.Fatalf("installer unexpectedly succeeded after injected failure:\n%s", output)
	}
	for _, tool := range []string{"mssqlrelay", "MSSqlPwner", "gpoParser", "ghostSPN"} {
		if !strings.Contains(output, "Installing "+tool) {
			t.Fatalf("installer did not attempt %s after the first failure:\n%s", tool, output)
		}
	}
	for _, status := range []string{"mssqlrelay: Failed", "MSSqlPwner: Failed", "gpoParser: Failed", "ghostSPN: Failed"} {
		if !strings.Contains(output, status) {
			t.Fatalf("summary omitted %s:\n%s", status, output)
		}
	}
	logged, readErr := os.ReadFile(logPath)
	if readErr != nil || !strings.Contains(string(logged), "git+https://github.com/CompassSecurity/mssqlrelay.git") {
		t.Fatalf("mssqlrelay was not passed a Git source to pipx: %q (%v)", logged, readErr)
	}
}

func TestInstallerBloodyADExistingDetailIdempotent(t *testing.T) {
	bin := t.TempDir()
	writeExecutable(t, bin, "bloodyAD", `echo 'get writable --detail'`)
	writeExecutable(t, bin, "pipx", `echo should-not-install >&2; exit 99`)
	for i := 0; i < 2; i++ {
		output, err := runInstaller(t, bin, "--with-bloodyad")
		if err != nil || !strings.Contains(output, "BloodyAD: Already installed") {
			t.Fatalf("%v %s", err, output)
		}
	}
}
func TestInstallerReportsMissingNetExecModules(t *testing.T) {
	bin := t.TempDir()
	mockNetExecUpstream(t, bin, false)
	t.Setenv("MOCK_NETEXEC_MODULES", "missing")
	writeExecutable(t, bin, "nxc", `echo 'old NetExec'; exit 0`)
	output, err := runInstaller(t, bin, "--with-netexec")
	if err == nil || !strings.Contains(output, "NetExec modules unavailable") {
		t.Fatalf("%v %s", err, output)
	}
}

func TestBloodyADDetectionOnSupportedDistributions(t *testing.T) {
	for _, release := range []string{"ID=kali\nID_LIKE=debian\n", "ID=arch\n", "ID=omarchy\nID_LIKE=arch\n", "ID=cachyos\nID_LIKE=arch\n", "ID=cachyos\n"} {
		t.Run(strings.Fields(release)[0], func(t *testing.T) {
			bin := t.TempDir()
			releasePath := filepath.Join(bin, "os-release")
			os.WriteFile(releasePath, []byte(release), 0600)
			t.Setenv("PWNFlow_OS_RELEASE", releasePath)
			writeExecutable(t, bin, "bloodyAD", `echo 'get writable --detail'`)
			output, err := runInstaller(t, bin, "--with-bloodyad")
			if err != nil || !strings.Contains(output, "BloodyAD: Already installed") {
				t.Fatalf("%v %s", err, output)
			}
		})
	}
}

func TestInstallerDetectsKaliLowercaseBloodyAD(t *testing.T) {
	bin := t.TempDir()
	writeExecutable(t, bin, "bloodyAD", `exit 1`)
	writeExecutable(t, bin, "bloodyad", `echo --detail`)
	writeExecutable(t, bin, "pipx", `echo should-not-install >&2; exit 99`)
	output, err := runInstaller(t, bin, "--with-bloodyad")
	if err != nil || !strings.Contains(output, "BloodyAD: Already installed") {
		t.Fatalf("%v %s", err, output)
	}
}

const mockNetExecSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const mockNetExecNewSHA = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

// All upstream/install operations below are stand-ins. The fake Python creates
// only shell scripts inside t.TempDir; it never invokes pip or downloads code.
func mockNetExecUpstream(t *testing.T, bin string, current bool) string {
	t.Helper()
	root := os.Getenv("PWNFLOW_TOOLS_DIR")
	if root == "" {
		root = t.TempDir()
		t.Setenv("PWNFLOW_TOOLS_DIR", root)
	}
	t.Setenv("MOCK_UPSTREAM_SHA", mockNetExecSHA)
	t.Setenv("MOCK_NETEXEC_LOG", filepath.Join(t.TempDir(), "netexec.log"))
	t.Setenv("PWNFLOW_NETEXEC", "")
	t.Setenv("PWNFLOW_NETEXEC_REVISION", "")
	for _, name := range []string{"mkdir", "mktemp", "readlink", "ln", "mv", "rm"} {
		writeExecutable(t, bin, name, `exec /usr/bin/`+name+` "$@"`)
	}
	writeExecutable(t, bin, "git", `case "$*" in
 *ls-remote*) printf '%s\n' upstream >> "$MOCK_NETEXEC_LOG"; [ "$MOCK_UPSTREAM_OFFLINE" = 1 ] && exit 1; printf 'ref: refs/heads/main\tHEAD\n%s\tHEAD\n' "$MOCK_UPSTREAM_SHA";;
 *--version*) echo git-mock;;
 *"rev-parse HEAD"*) echo 8ca8a7905c3aec98b9b1e610c03688cbd361ddb0;;
 esac`)
	for _, name := range []string{"cargo", "rustc", "cc", "gcc"} {
		writeExecutable(t, bin, name, `exit 0`)
	}
	templates := t.TempDir()
	pythonBody := `environment=${0%/bin/python}
if [ "$1" = "-c" ]; then /bin/cat "$environment/revision"; exit $?; fi
if [ "$1" = "-m" ] && [ "$2" = "pip" ]; then
 printf '%s\n' "$*" >> "$MOCK_NETEXEC_LOG"
 [ "$MOCK_UPDATE_FAIL" = 1 ] && exit 1
 printf '%s\n' "${4##*@}" > "$environment/revision"
 exit 0
fi
exit 1`
	nxcBody := `case "$*" in
 --help) exit 0;;
 --version) echo "${MOCK_NETEXEC_VERSION:-1.5.1 - mock-upstream - aaaaaaaa}"; exit "${MOCK_NETEXEC_VERSION_EXIT:-0}";;
  esac
if [ "$2" = "-L" ]; then
 [ -n "$MOCK_NXC_PATH_LOG" ] && printf '%s\n' "$NXC_PATH" >> "$MOCK_NXC_PATH_LOG"
 [ "$MOCK_NETEXEC_MODULES" = failure ] && exit 1
 if [ "$MOCK_NETEXEC_MODULES" = missing ] && [ "$1" = smb ]; then echo '[*] enum_av only'; exit 0; fi
 if [ "$MOCK_NETEXEC_MODULES" = schema ] && [ "$1" = mssql ]; then echo "[-] Schema mismatch detected for table 'hosts' in protocol 'MSSQL'"; echo "[-] Then remove the MSSQL DB (rm -f mssql.db) and run nxc to initialize the new DB"; exit 0; fi
 if [ "$MOCK_NETEXEC_MODULES" = removed ] && [ "$1" = smb ]; then echo '[*] spooler               [REMOVED] integrated elsewhere'; exit 0; fi
fi
` + mockNetExecListing() + `exit 1`
	writeExecutable(t, templates, "python", pythonBody)
	writeExecutable(t, templates, "nxc", nxcBody)
	t.Setenv("MOCK_NETEXEC_TEMPLATE", templates)
	writeExecutable(t, bin, "python3", `case "$*" in
 --version) echo Python-mock; exit 0;;
 "-m venv --help") exit 0;;
 esac
if [ "$1" = "-m" ] && [ "$2" = "venv" ]; then
 /bin/mkdir -p "$3/bin"
 /bin/cp "$MOCK_NETEXEC_TEMPLATE/python" "$3/bin/python"
 /bin/cp "$MOCK_NETEXEC_TEMPLATE/nxc" "$3/bin/nxc"
 exit 0
fi
exit 1`)
	if current {
		environment := filepath.Join(root, "NetExec", "versions", "existing")
		if err := os.MkdirAll(filepath.Join(environment, "bin"), 0700); err != nil {
			t.Fatal(err)
		}
		writeExecutable(t, filepath.Join(environment, "bin"), "python", pythonBody)
		writeExecutable(t, filepath.Join(environment, "bin"), "nxc", nxcBody)
		if err := os.WriteFile(filepath.Join(environment, "revision"), []byte(mockNetExecSHA), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(environment, filepath.Join(root, "NetExec", "current")); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(root, "NetExec")
}

func TestNetExecLatestUpstreamPolicy(t *testing.T) {
	for _, tc := range []struct {
		name, release string
		current       bool
	}{
		{"missing-kali", "ID=kali\n", false},
		{"outdated-kali-apt", "ID=kali\n", false},
		{"outdated-arch", "ID=arch\n", false},
		{"outdated-omarchy", "ID=omarchy\nID_LIKE=arch\n", false},
		{"outdated-cachyos", "ID=cachyos\n", false},
		{"current-managed", "ID=kali\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin := t.TempDir()
			root := mockNetExecUpstream(t, bin, tc.current)
			release := filepath.Join(t.TempDir(), "os-release")
			os.WriteFile(release, []byte(tc.release), 0600)
			t.Setenv("PWNFlow_OS_RELEASE", release)
			if strings.HasPrefix(tc.name, "outdated") {
				writeExecutable(t, bin, "nxc", `echo old-distro-version`)
			}
			output, err := runInstaller(t, bin, "--with-netexec")
			if err != nil {
				t.Fatalf("%v\n%s", err, output)
			}
			active, err := os.Readlink(filepath.Join(root, "current"))
			if err != nil {
				t.Fatal(err)
			}
			revision, err := os.ReadFile(filepath.Join(active, "revision"))
			if err != nil || strings.TrimSpace(string(revision)) != mockNetExecSHA {
				t.Fatalf("%s %v", revision, err)
			}
			if !strings.Contains(output, "PwnFlow modules available") || !strings.Contains(output, filepath.Join(root, "current", "bin", "nxc")) {
				t.Fatal(output)
			}
			output, err = runInstaller(t, bin, "--with-netexec")
			if err != nil || !strings.Contains(output, "Already current") {
				t.Fatalf("%v\n%s", err, output)
			}
			log, _ := os.ReadFile(os.Getenv("MOCK_NETEXEC_LOG"))
			installs := 1
			if tc.current {
				installs = 0
			}
			if strings.Count(string(log), "-m pip install") != installs || strings.Count(string(log), "upstream") != 2 {
				t.Fatalf("not idempotent or upstream not rechecked: %s", log)
			}
		})
	}
}

func TestNetExecUpgradeRollbackAndFailures(t *testing.T) {
	for _, failure := range []string{"none", "pip", "missing-module", "removed-module", "listing", "offline"} {
		t.Run(failure, func(t *testing.T) {
			bin := t.TempDir()
			root := mockNetExecUpstream(t, bin, true)
			original, _ := os.Readlink(filepath.Join(root, "current"))
			t.Setenv("MOCK_UPSTREAM_SHA", mockNetExecNewSHA)
			switch failure {
			case "pip":
				t.Setenv("MOCK_UPDATE_FAIL", "1")
			case "missing-module":
				t.Setenv("MOCK_NETEXEC_MODULES", "missing")
			case "removed-module":
				t.Setenv("MOCK_NETEXEC_MODULES", "removed")
			case "listing":
				t.Setenv("MOCK_NETEXEC_MODULES", "failure")
			case "offline":
				t.Setenv("MOCK_UPSTREAM_OFFLINE", "1")
			}
			output, err := runInstaller(t, bin, "--with-netexec")
			active, _ := os.Readlink(filepath.Join(root, "current"))
			if failure == "none" {
				if err != nil || active == original {
					t.Fatalf("upgrade failed: %v %s", err, output)
				}
			} else {
				if err == nil || active != original || !strings.Contains(output, "NetExec: Failed") {
					t.Fatalf("failed update activated or misreported: %v %s", err, output)
				}
				if failure == "removed-module" && !strings.Contains(output, "smb:spooler") {
					t.Fatalf("removed module not named: %s", output)
				}
				entries, _ := os.ReadDir(filepath.Join(root, "versions"))
				if len(entries) != 1 {
					t.Fatalf("unverified stage retained: %v", entries)
				}
			}
		})
	}
}

func TestNetExecExplicitSelectionAndPin(t *testing.T) {
	bin := t.TempDir()
	root := mockNetExecUpstream(t, bin, true)
	explicit := filepath.Join(root, "current", "bin", "nxc")
	t.Setenv("PWNFLOW_NETEXEC", explicit)
	t.Setenv("MOCK_UPSTREAM_SHA", mockNetExecNewSHA)
	t.Setenv("PWNFLOW_NETEXEC_REVISION", mockNetExecSHA)
	output, err := runInstaller(t, bin, "--with-netexec")
	if err != nil || !strings.Contains(output, "selected explicit NetExec") {
		t.Fatalf("%v %s", err, output)
	}
	t.Setenv("PWNFLOW_NETEXEC_REVISION", "")
	output, err = runInstaller(t, bin, "--with-netexec")
	if err == nil || !strings.Contains(output, "unset the override") {
		t.Fatalf("incompatible override silently replaced: %v %s", err, output)
	}
}

func TestNetExecOfficialGitProvenance(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("Python needed for metadata-only provenance fixture")
	}
	data, err := os.ReadFile("install.sh")
	if err != nil {
		t.Fatal(err)
	}
	source := string(data)
	start := strings.Index(source, "netexec_revision() {")
	end := strings.Index(source[start:], "\nverify_netexec()") + start
	function := source[start:end]
	for _, official := range []bool{true, false} {
		t.Run(fmt.Sprint(official), func(t *testing.T) {
			root := t.TempDir()
			bin := filepath.Join(root, "bin")
			os.MkdirAll(bin, 0700)
			writeExecutable(t, bin, "nxc", `exit 0`)
			writeExecutable(t, bin, "python", fmt.Sprintf("exec %q \"$@\"", python))
			site := t.TempDir()
			dist := filepath.Join(site, "netexec-1.0.dist-info")
			os.MkdirAll(dist, 0700)
			os.WriteFile(filepath.Join(dist, "METADATA"), []byte("Name: netexec\nVersion: 1.0\n"), 0600)
			url := "https://github.com/Pennyw0rth/NetExec"
			if !official {
				url = "https://example.test/unofficial/NetExec"
			}
			metadata := fmt.Sprintf(`{"url":%q,"vcs_info":{"vcs":"git","commit_id":%q}}`, url, mockNetExecSHA)
			os.WriteFile(filepath.Join(dist, "direct_url.json"), []byte(metadata), 0600)
			command := exec.Command("bash", "-c", function+"\nnetexec_revision \"$1\"", "_", filepath.Join(bin, "nxc"))
			command.Env = append(os.Environ(), "PYTHONPATH="+site)
			output, err := command.CombinedOutput()
			if official {
				if err != nil || strings.TrimSpace(string(output)) != mockNetExecSHA {
					t.Fatalf("%v %s", err, output)
				}
			} else if err == nil {
				t.Fatal("unofficial provenance accepted")
			}
		})
	}
}

func TestNetExecReusesOfficialPipxEnvironment(t *testing.T) {
	bin := t.TempDir()
	root := mockNetExecUpstream(t, bin, true)
	env, _ := os.Readlink(filepath.Join(root, "current"))
	os.Remove(filepath.Join(root, "current"))
	os.Symlink(filepath.Join(env, "bin", "nxc"), filepath.Join(bin, "nxc"))
	output, err := runInstaller(t, bin, "--with-netexec")
	if err != nil || !strings.Contains(output, "Already current") {
		t.Fatalf("%v %s", err, output)
	}
	active, _ := os.Readlink(filepath.Join(root, "current"))
	if active != env {
		t.Fatalf("replaced verified existing environment: %s", active)
	}
	data, _ := os.ReadFile(os.Getenv("MOCK_NETEXEC_LOG"))
	if strings.Contains(string(data), "pip install") {
		t.Fatalf("reinstalled current pipx environment: %s", data)
	}
}

func TestNetExecFailedFirstInstallDoesNotActivate(t *testing.T) {
	bin := t.TempDir()
	root := mockNetExecUpstream(t, bin, false)
	t.Setenv("MOCK_UPDATE_FAIL", "1")
	output, err := runInstaller(t, bin, "--with-netexec")
	if err == nil || !strings.Contains(output, "NetExec: Failed") {
		t.Fatalf("%v %s", err, output)
	}
	if _, err := os.Lstat(filepath.Join(root, "current")); !os.IsNotExist(err) {
		t.Fatalf("partial active installation: %v", err)
	}
	entries, _ := os.ReadDir(filepath.Join(root, "versions"))
	if len(entries) != 0 {
		t.Fatal(entries)
	}
}

func TestNetExecActivationFailureRetainsPrevious(t *testing.T) {
	bin := t.TempDir()
	root := mockNetExecUpstream(t, bin, true)
	original, _ := os.Readlink(filepath.Join(root, "current"))
	t.Setenv("MOCK_UPSTREAM_SHA", mockNetExecNewSHA)
	writeExecutable(t, bin, "mv", `exit 1`)
	output, err := runInstaller(t, bin, "--with-netexec")
	active, _ := os.Readlink(filepath.Join(root, "current"))
	if err == nil || active != original || !strings.Contains(output, "activation failed") {
		t.Fatalf("%v %s", err, output)
	}
	if _, err := os.Stat(filepath.Join(root, "last-update-error")); err != nil {
		t.Fatal(err)
	}
}

func TestNetExecOfficialVersionExitCompatibility(t *testing.T) {
	for _, tc := range []struct {
		name, banner, code string
		ok                 bool
	}{
		{"upstream-info-exit", "1.5.1 - Yippie-Ki-Yay - aaaaaaaa", "1", true},
		{"failed-banner", "Traceback: import failure", "1", false},
		{"other-error", "1.5.1 - upstream - aaaaaaaa", "3", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin := t.TempDir()
			mockNetExecUpstream(t, bin, false)
			t.Setenv("MOCK_NETEXEC_VERSION", tc.banner)
			t.Setenv("MOCK_NETEXEC_VERSION_EXIT", tc.code)
			output, err := runInstaller(t, bin, "--with-netexec")
			if (err == nil) != tc.ok {
				t.Fatalf("%v %s", err, output)
			}
			if tc.ok && !strings.Contains(output, "compatibility note") {
				t.Fatal(output)
			}
		})
	}
}

func TestNetExecCurrentPipxShadowedByDistribution(t *testing.T) {
	bin := t.TempDir()
	root := mockNetExecUpstream(t, bin, true)
	environment, _ := os.Readlink(filepath.Join(root, "current"))
	os.Remove(filepath.Join(root, "current"))
	pipxBin := t.TempDir()
	t.Setenv("PIPX_BIN_DIR", pipxBin)
	os.Symlink(filepath.Join(environment, "bin", "nxc"), filepath.Join(pipxBin, "nxc"))
	writeExecutable(t, bin, "nxc", `echo 'old distribution NetExec'`)
	output, err := runInstaller(t, bin, "--with-netexec")
	if err != nil || !strings.Contains(output, "outside active PATH") {
		t.Fatalf("%v %s", err, output)
	}
	selected, _ := os.Readlink(filepath.Join(root, "current"))
	if selected != environment {
		t.Fatalf("current pipx environment not adopted: %s", selected)
	}
	data, _ := os.ReadFile(os.Getenv("MOCK_NETEXEC_LOG"))
	if strings.Contains(string(data), "pip install") {
		t.Fatalf("duplicated current environment: %s", data)
	}
}

// pwnflowNetExecModules returns the registry's `-M` modules as sorted
// "protocol:module" entries, the form install.sh lists them in.
func pwnflowNetExecModules() []string {
	seen := map[string]bool{}
	var result []string
	for _, registered := range netexec.RegisteredModules() {
		module, ok := registered.(netexec.Module)
		if !ok || module.ModuleName() == "" {
			continue
		}
		entry := strings.ToLower(string(module.Protocol())) + ":" + module.ModuleName()
		if !seen[entry] {
			seen[entry] = true
			result = append(result, entry)
		}
	}
	sort.Strings(result)
	return result
}

// mockNetExecListing is a shell fragment that answers `nxc <protocol> -L`
// with every module PwnFlow needs for that protocol.
func mockNetExecListing() string {
	byProtocol := map[string][]string{}
	for _, entry := range pwnflowNetExecModules() {
		protocol, module, _ := strings.Cut(entry, ":")
		byProtocol[protocol] = append(byProtocol[protocol], fmt.Sprintf("[*] %-24s mock module", module))
	}
	var b strings.Builder
	b.WriteString(`if [ "$2" = "-L" ]; then case "$1" in `)
	protocols := make([]string, 0, len(byProtocol))
	for protocol := range byProtocol {
		protocols = append(protocols, protocol)
	}
	sort.Strings(protocols)
	for _, protocol := range protocols {
		fmt.Fprintf(&b, "%s) printf '%%s\\n' '%s';; ", protocol, strings.Join(byProtocol[protocol], "' '"))
	}
	b.WriteString("esac; exit 0; fi; ")
	return b.String()
}

// The installer must accept a NetExec build only if it offers every module
// PwnFlow runs, so its list has to stay equal to the module registry.
func TestInstallerNetExecModulesMatchRegistry(t *testing.T) {
	data, err := os.ReadFile("install.sh")
	if err != nil {
		t.Fatal(err)
	}
	source := string(data)
	start := strings.Index(source, "PWNFLOW_NETEXEC_MODULES=(")
	if start < 0 {
		t.Fatal("install.sh has no PWNFLOW_NETEXEC_MODULES list")
	}
	end := strings.Index(source[start:], "\n)") + start
	listed := strings.Fields(source[start+len("PWNFLOW_NETEXEC_MODULES=(") : end])
	sort.Strings(listed)
	want := pwnflowNetExecModules()
	if strings.Join(listed, " ") != strings.Join(want, " ") {
		t.Fatalf("install.sh PWNFLOW_NETEXEC_MODULES differs from the registry:\n got: %v\nwant: %v", listed, want)
	}
}

// An old NetExec workspace database is local state: the installer reports
// it and does not reject the build as missing modules.
// The installer verifies NetExec with the same state directory PwnFlow runs it
// with, so the operator's ~/.nxc (often written by an older distribution
// package) cannot hide modules from either.
func TestInstallerVerifiesNetExecWithPwnFlowStateDirectory(t *testing.T) {
	bin := t.TempDir()
	mockNetExecUpstream(t, bin, false)
	t.Setenv("NXC_PATH", "")
	os.Unsetenv("NXC_PATH")
	log := filepath.Join(t.TempDir(), "nxc-path.log")
	t.Setenv("MOCK_NXC_PATH_LOG", log)
	output, err := runInstaller(t, bin, "--with-netexec")
	if err != nil || !strings.Contains(output, "PwnFlow modules available") {
		t.Fatalf("%v %s", err, output)
	}
	data, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(os.Getenv("PWNFLOW_TOOLS_DIR"), "NetExec", "home")
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line != want {
			t.Fatalf("nxc -L ran with NXC_PATH=%q, want %q", line, want)
		}
	}
	if info, err := os.Stat(want); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("state directory: %v %v", info, err)
	}
}

func TestInstallerToleratesOldNetExecWorkspaceSchema(t *testing.T) {
	bin := t.TempDir()
	mockNetExecUpstream(t, bin, false)
	t.Setenv("MOCK_NETEXEC_MODULES", "schema")
	output, err := runInstaller(t, bin, "--with-netexec")
	if err != nil || !strings.Contains(output, "mssql workspace database has an old schema") || !strings.Contains(output, "PwnFlow modules available") {
		t.Fatalf("%v %s", err, output)
	}
}

// freshKaliPython is a Python whose venv module answers --help but cannot create
// an environment until python3-venv (ensurepip) is installed - the state of a
// fresh Kali - and whose headers are missing until python3-dev is installed.
func freshKaliPython(t *testing.T, bin, log string) {
	t.Helper()
	include := t.TempDir()
	t.Setenv("MOCK_INCLUDE", include)
	t.Setenv("MOCK_BIN", bin)
	writeExecutable(t, bin, "python3", `printf '%s\n' "python3 $*" >> "`+log+`"
case "$*" in
--version) echo 'Python 3.14.10'; exit 0 ;;
"-m venv --help") exit 0 ;;
-c*sysconfig*) echo "$MOCK_INCLUDE"; exit 0 ;;
esac
if [ "$1" = "-m" ] && [ "$2" = "venv" ]; then
  if [ ! -f "$MOCK_BIN/venv-installed" ]; then echo "The virtual environment was not created successfully because ensurepip is not available." >&2; exit 1; fi
  /usr/bin/mkdir -p "$3/bin"
  printf '%s\n' '#!/bin/sh' 'case "$2" in' '--help) echo "Commands:"; echo "  find  Enumerate LDAP for SCCM assets."; echo "  show  Show and/or recon table results."; exit 0 ;;' 'find) if [ "$3" = "--help" ]; then echo "-u -p -d -dc-ip -ldaps"; exit 0; fi; exit 0 ;;' 'esac' 'exit 0' > "$3/bin/python3"
  printf '%s\n' '#!/bin/sh' 'exit 0' > "$3/bin/pip3"
  /bin/chmod 700 "$3/bin/python3" "$3/bin/pip3"
  exit 0
fi
exit 0`)
	writeExecutable(t, bin, "sudo", `if [ "$1" = "-n" ]; then shift; fi; if [ "$1" = "-v" ]; then exit 0; fi; if [ "$1" = "env" ]; then shift; exec /usr/bin/env "$@"; fi; exec "$@"`)
	writeExecutable(t, bin, "grep", `exec /usr/bin/grep "$@"`)
	writeExecutable(t, bin, "dpkg-query", `case "$3" in build-essential) printf '%s\n' 'install ok installed';; *) exit 1;; esac`)
	writeExecutable(t, bin, "apt-get", `printf '%s\n' "apt-get $*" >> "`+log+`"
case " $* " in *" -s install "*) exit 0;; esac
case " $* " in *" install "*python3-venv*) : > "$MOCK_BIN/venv-installed";; esac
case " $* " in *" install "*python3-dev*) : > "$MOCK_INCLUDE/Python.h";; esac
exit 0`)
	writeExecutable(t, bin, "apt-cache", `exit 0`)
}

// On a fresh Kali the venv module's help works but environments cannot be
// created. The installer must install python3-venv and the native build
// prerequisites once, before the first Python tool, instead of failing every
// Python tool and installing them later.
func TestInstallerPreparesPythonBeforeTheFirstPythonToolOnFreshKali(t *testing.T) {
	bin := t.TempDir()
	log := filepath.Join(t.TempDir(), "calls.log")
	toolsRoot := t.TempDir()
	t.Setenv("PWNFLOW_TOOLS_DIR", toolsRoot)
	t.Setenv("PWNFlow_ASSUME_YES", "1")
	t.Setenv("FAKE_PR_HEAD", pr11Head)
	writeSCCMToolMocks(t, bin, log)
	freshKaliPython(t, bin, log)
	output, err := runInstaller(t, bin, "--with-sccmhunter", "--with-pxethief")
	if err != nil {
		t.Fatalf("installation failed: %v\n%s", err, output)
	}
	if !strings.Contains(output, "SCCMhunter: Installed") || !strings.Contains(output, "PXEThief: Installed") {
		t.Fatalf("tools not installed:\n%s", output)
	}
	calls, _ := os.ReadFile(log)
	var installs []string
	firstToolVenv, firstInstall := -1, -1
	for index, line := range strings.Split(string(calls), "\n") {
		if strings.HasPrefix(line, "apt-get") && strings.Contains(line, " install ") && !strings.Contains(line, " -s ") {
			installs = append(installs, line)
			if firstInstall < 0 {
				firstInstall = index
			}
		}
		if firstToolVenv < 0 && strings.HasPrefix(line, "python3 -m venv "+toolsRoot) {
			firstToolVenv = index
		}
	}
	if len(installs) != 1 {
		t.Fatalf("want one package installation, got %#v", installs)
	}
	for _, want := range []string{"python3-venv", "python3-dev", "libkrb5-dev"} {
		if !strings.Contains(installs[0], want) {
			t.Fatalf("installation lacks %s: %s", want, installs[0])
		}
	}
	if strings.Contains(installs[0], "build-essential") {
		t.Fatalf("installed package that is already present: %s", installs[0])
	}
	if firstToolVenv < 0 || firstInstall > firstToolVenv {
		t.Fatalf("a tool environment was attempted before the prerequisites were installed:\n%s", calls)
	}
}

// A previous failed run leaves .venv with an interpreter but no pip. The next run
// must rebuild it instead of failing on the missing pip forever.
func TestInstallerRebuildsAnIncompleteCheckoutEnvironment(t *testing.T) {
	bin := t.TempDir()
	log := filepath.Join(t.TempDir(), "calls.log")
	toolsRoot := t.TempDir()
	t.Setenv("PWNFLOW_TOOLS_DIR", toolsRoot)
	writeSCCMToolMocks(t, bin, log)
	writeExecutable(t, bin, "rm", `exec /usr/bin/rm "$@"`)
	writeFailingPackageManagerMocks(t, bin)
	root := filepath.Join(toolsRoot, "sccmhunter")
	createCheckoutLayout(t, root, "sccmhunter.py", "")
	writeExecutable(t, filepath.Join(root, ".venv", "bin"), "python3", `exit 1`)
	output, err := runInstaller(t, bin, "--with-sccmhunter")
	if err != nil {
		t.Fatalf("installation failed: %v\n%s", err, output)
	}
	if !strings.Contains(output, "is incomplete; recreating it") || !strings.Contains(output, "SCCMhunter: Installed") {
		t.Fatalf("incomplete environment not rebuilt:\n%s", output)
	}
	if _, err := os.Stat(filepath.Join(root, ".venv", "bin", "pip3")); err != nil {
		t.Fatalf("rebuilt environment has no pip3: %v", err)
	}
}

// git refuses to fetch into the checked-out branch, which is where a previous
// install leaves PXEThief. The re-fetch must detach first.
func TestInstallerDetachesPXEThiefBeforeRefetchingPullRequest(t *testing.T) {
	bin := t.TempDir()
	log := filepath.Join(t.TempDir(), "calls.log")
	toolsRoot := t.TempDir()
	t.Setenv("PWNFLOW_TOOLS_DIR", toolsRoot)
	t.Setenv("FAKE_PR_HEAD", pr11Head)
	writeSCCMToolMocks(t, bin, log)
	writeExecutable(t, bin, "git", `printf '%s\n' "git $*" >> "`+log+`"
case "$*" in
*"symbolic-ref --short -q HEAD"*) echo pr-11 ;;
*"rev-parse HEAD"*) echo "$FAKE_PR_HEAD" ;;
esac
exit 0`)
	writeExecutable(t, bin, "rm", `exec /usr/bin/rm "$@"`)
	writeFailingPackageManagerMocks(t, bin)
	root := filepath.Join(toolsRoot, "PXEThief")
	createCheckoutLayout(t, root, "pxethief.py", "0123456789abcdef0123456789abcdef01234567")
	output, err := runInstaller(t, bin, "--with-pxethief")
	if err != nil {
		t.Fatalf("re-fetch failed: %v\n%s", err, output)
	}
	calls, _ := os.ReadFile(log)
	detach := strings.Index(string(calls), "-C "+root+" checkout -q --detach")
	fetch := strings.Index(string(calls), "-C "+root+" fetch origin pull/11/head:pr-11")
	if detach < 0 || fetch < 0 || detach > fetch {
		t.Fatalf("checkout not detached before the fetch:\n%s", calls)
	}
}

// SCCMSecrets: an existing checkout is reused instead of cloned over, and a
// broken environment is reported as failed, never as installed.
func TestInstallerSCCMSecretsReusesCheckoutAndReportsBrokenEnvironment(t *testing.T) {
	bin := t.TempDir()
	log := filepath.Join(t.TempDir(), "calls.log")
	toolsRoot := t.TempDir()
	t.Setenv("PWNFLOW_TOOLS_DIR", toolsRoot)
	writeSCCMToolMocks(t, bin, log)
	writeFailingPackageManagerMocks(t, bin)
	root := filepath.Join(toolsRoot, "SCCMSecrets")
	if err := os.MkdirAll(filepath.Join(root, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, contents := range map[string]string{"SCCMSecrets.py": "# entry\n", "requirements.txt": "x\n"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(contents), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	output, err := runInstaller(t, bin, "--with-sccmsecrets")
	if err != nil {
		t.Fatalf("reuse failed: %v\n%s", err, output)
	}
	calls, _ := os.ReadFile(log)
	if strings.Contains(string(calls), "git clone") || !strings.Contains(output, "Reusing the existing SCCMSecrets checkout") || !strings.Contains(output, "SCCMSecrets: Installed") {
		t.Fatalf("existing checkout not reused:\n%s\n%s", output, calls)
	}

	// Now the environment cannot be built: the result must say so.
	if err := os.RemoveAll(filepath.Join(root, ".venv")); err != nil {
		t.Fatal(err)
	}
	writeExecutable(t, bin, "python3", `if [ "$1" = "-m" ] && [ "$2" = "venv" ]; then exit 1; fi; exit 0`)
	output, err = runInstaller(t, bin, "--with-sccmsecrets")
	if err == nil || strings.Contains(output, "SCCMSecrets: Installed") || !strings.Contains(output, "SCCMSecrets: Failed") {
		t.Fatalf("broken environment reported as installed: %v\n%s", err, output)
	}
}
