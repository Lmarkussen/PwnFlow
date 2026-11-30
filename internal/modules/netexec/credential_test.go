package netexec

import (
	"slices"
	"strings"
	"testing"

	"github.com/pwnflow/pwnflow/internal/modules"
)

func hashRuntime() *modules.Runtime {
	runtime := testRuntime()
	runtime.Password, runtime.NTHash = "", "31d6cfe0d16ae931b73c59d7e0c089c0"
	return runtime
}

func TestNetExecLogsInWithTheHashWherePossible(t *testing.T) {
	ResetCapabilities()
	for _, id := range []string{"kerberoasting", "smb-shares"} {
		module := findModule(t, id)
		args := module.CommandArgs(hashRuntime())
		if !containsPair(args, "-H", "31d6cfe0d16ae931b73c59d7e0c089c0") || slices.Contains(args, "-p") {
			t.Fatalf("%s: %v", id, args)
		}
		if preview := module.CommandPreview(hashRuntime()); strings.Contains(preview, "31d6cfe0d16ae931b73c59d7e0c089c0") {
			t.Fatalf("%s preview shows the hash: %s", id, preview)
		}
		if ok, _ := modules.SupportsCredential(module, hashRuntime()); !ok {
			t.Fatalf("%s refused a hash", id)
		}
	}
	for _, module := range RegisteredModules() {
		if module.Protocol() == modules.ProtocolSSH || module.Protocol() == modules.ProtocolFTP || module.Protocol() == modules.ProtocolVNC {
			if ok, _ := modules.SupportsCredential(module, hashRuntime()); ok {
				t.Fatalf("%s claims hash support", module.ID())
			}
		}
	}
}
