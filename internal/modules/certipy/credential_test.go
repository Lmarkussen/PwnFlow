package certipy

import (
	"slices"
	"strings"
	"testing"
)

func TestCertipyHashLogin(t *testing.T) {
	runtime := testRuntime(t)
	runtime.Password, runtime.NTHash = "", "31d6cfe0d16ae931b73c59d7e0c089c0"
	args := moduleFor(t, "certipy-adcs-discovery").commandArgs(runtime, "p", true)
	if !slices.Contains(args, "-hashes") || args[slices.Index(args, "-hashes")+1] != ":31d6cfe0d16ae931b73c59d7e0c089c0" || slices.Contains(args, "-p") {
		t.Fatalf("args %v", args)
	}
	if preview := moduleFor(t, "certipy-adcs-discovery").CommandPreview(runtime); strings.Contains(preview, "31d6cfe0d16ae931b73c59d7e0c089c0") {
		t.Fatalf("preview %s", preview)
	}
}

func TestCertipyKerberosLogin(t *testing.T) {
	runtime := testRuntime(t)
	runtime.Password, runtime.CCache, runtime.DCHost = "", "/tmp/user.ccache", "dc01.corp.example"
	args := strings.Join(moduleFor(t, "certipy-adcs-discovery").commandArgs(runtime, "p", true), " ")
	if !strings.Contains(args, "-k -no-pass -target dc01.corp.example") || !strings.Contains(args, "-dc-ip 198.51.100.10") || strings.Contains(args, " -p ") {
		t.Fatalf("args %s", args)
	}
}
