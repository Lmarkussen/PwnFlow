package specialized

import (
	"strings"
	"testing"

	"github.com/pwnflow/pwnflow/internal/modules"
)

func TestSpecializedHashLogin(t *testing.T) {
	runtime := &modules.Runtime{Target: "198.51.100.10", Domain: "corp.example", Username: "audituser", NTHash: "31d6cfe0d16ae931b73c59d7e0c089c0"}
	want := map[string]string{
		"bloodyad-writable": "-p :31d6cfe0d16ae931b73c59d7e0c089c0", "mssqlrelay-check": "-hashes :31d6cfe0d16ae931b73c59d7e0c089c0",
		"mssqlpwner-enumerate": "-hashes :31d6cfe0d16ae931b73c59d7e0c089c0", "gpoparser-remote": "-H 31d6cfe0d16ae931b73c59d7e0c089c0",
	}
	for _, module := range Modules() {
		args := strings.Join(module.definition.Args(runtime, "out"), " ")
		ok, _ := modules.SupportsCredential(module, runtime)
		switch expected, listed := want[module.ID()]; {
		case listed:
			if !ok || !strings.Contains(args, expected) {
				t.Fatalf("%s: supported=%v args=%s", module.ID(), ok, args)
			}
			if strings.Contains(module.CommandPreview(runtime), "31d6cfe0d16ae931b73c59d7e0c089c0") {
				t.Fatalf("%s preview shows the hash", module.ID())
			}
		case module.ID() == "ghostspn-audit":
			if ok {
				t.Fatal("ghostSPN claims hash support")
			}
		}
	}
}

func TestSpecializedKerberosLogin(t *testing.T) {
	runtime := &modules.Runtime{Target: "198.51.100.10", Domain: "corp.example", Username: "audituser", CCache: "/tmp/user.ccache", DCHost: "dc01.corp.example"}
	want := map[string]string{"bloodyad-writable": "-H dc01.corp.example -i 198.51.100.10", "gpoparser-remote": "-s dc01.corp.example"}
	for _, module := range Modules() {
		ok, _ := modules.SupportsCredential(module, runtime)
		if expected, listed := want[module.ID()]; listed {
			args := strings.Join(module.definition.Args(runtime, "out"), " ")
			if !ok || !strings.Contains(args, expected) || !strings.Contains(args, " -k") || strings.Contains(args, " -p ") {
				t.Fatalf("%s: supported=%v args=%s", module.ID(), ok, args)
			}
		}
		if (module.ID() == "mssqlrelay-check" || module.ID() == "ghostspn-audit") && ok {
			t.Fatalf("%s claims Kerberos support", module.ID())
		}
	}
}
