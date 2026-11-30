package kerberos

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fakeCertipy(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "certipy")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func pfxFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "user.pfx")
	if err := os.WriteFile(path, []byte("pfx"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestFromCertificateRunsPKINITWithoutRequestingTheHash(t *testing.T) {
	argsFile := filepath.Join(t.TempDir(), "args")
	certipy := fakeCertipy(t, `printf '%s\n' "$@" > `+argsFile+`; echo '[*] Saving credential cache to audituser.ccache'; printf x > audituser.ccache`)
	state := t.TempDir()
	cache, err := FromCertificate(context.Background(), certipy, pfxFile(t), "Pfx-Secret", "CORP\\audituser", "corp.example", "198.51.100.10", state)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(cache) != "audituser.ccache" || !strings.HasPrefix(cache, state) {
		t.Fatalf("cache %s", cache)
	}
	data, _ := os.ReadFile(argsFile)
	args := strings.Fields(string(data))
	for _, want := range []string{"auth", "-no-hash", "-username", "audituser", "-domain", "corp.example", "-dc-ip", "198.51.100.10", "-password", "Pfx-Secret"} {
		if !strings.Contains(" "+strings.Join(args, " ")+" ", " "+want+" ") {
			t.Fatalf("missing %q in %v", want, args)
		}
	}
	// A second exchange never returns the first one's cache.
	again, err := FromCertificate(context.Background(), certipy, pfxFile(t), "", "audituser", "corp.example", "198.51.100.10", state)
	if err != nil || again == cache {
		t.Fatalf("second exchange %s, %v", again, err)
	}
}

func TestFromCertificateReportsFailureWithoutThePassword(t *testing.T) {
	certipy := fakeCertipy(t, `echo "[-] Got error: KDC_ERR_PADATA_TYPE_NOSUPP (password Pfx-Secret)"; echo "[-] Use -debug to print a stacktrace"; echo "[-] See the wiki for more information"; exit 0`)
	_, err := FromCertificate(context.Background(), certipy, pfxFile(t), "Pfx-Secret", "audituser", "corp.example", "198.51.100.10", t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "KDC_ERR_PADATA_TYPE_NOSUPP") || strings.Contains(err.Error(), "Pfx-Secret") {
		t.Fatalf("err %v", err)
	}
	if _, err := FromCertificate(context.Background(), certipy, "/nonexistent.pfx", "", "audituser", "corp.example", "198.51.100.10", t.TempDir()); err == nil {
		t.Fatal("a missing certificate was accepted")
	}
}
