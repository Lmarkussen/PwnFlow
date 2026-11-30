package netexec

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pwnflow/pwnflow/internal/modules"
	"github.com/pwnflow/pwnflow/internal/modules/networkhound"
)

// automaticMSSQLRuntime is a Default Enumeration runtime whose NetworkHound scan
// found SQL Server on one member and SMB on the domain controller only.
func automaticMSSQLRuntime(t *testing.T) *modules.Runtime {
	t.Helper()
	dir := t.TempDir()
	artifact := filepath.Join(dir, "ad_host_service.json")
	topology := filepath.Join(dir, "topology.json")
	services := `{"nodes":[{"properties":{"ip_addresses":["198.51.100.10"],"open_ports":[445]}},{"properties":{"ip_addresses":["198.51.100.33"],"open_ports":[445,1433]}}]}`
	if err := os.WriteFile(artifact, []byte(services), 0o600); err != nil {
		t.Fatal(err)
	}
	hosts := `{"nodes":[{"kinds":["Computer"],"properties":{"ip_addresses":["198.51.100.10"]}},{"kinds":["Computer"],"properties":{"ip_addresses":["198.51.100.33"]}}]}`
	if err := os.WriteFile(topology, []byte(hosts), 0o600); err != nil {
		t.Fatal(err)
	}
	runtime := testRuntime()
	runtime.Target = "198.51.100.10"
	runtime.AutomaticBatch = true
	runtime.BatchArtifacts = map[string]string{networkhound.AutomaticServiceArtifactKey: artifact, "networkhound-topology": topology}
	return runtime
}

// SQL Server lives on members, not on the domain controller; the MSSQL
// enumeration targets exactly the hosts that answered on TCP/1433.
func TestMSSQLEnumerationTargetsDiscoveredSQLServers(t *testing.T) {
	runtime := automaticMSSQLRuntime(t)
	for _, id := range []string{"mssql-databases", "mssql-enum-logins", "mssql-enum-links", "mssql-enum-impersonate"} {
		module := findModule(t, id)
		args := module.CommandArgs(runtime)
		if args[0] != "mssql" || args[1] != "198.51.100.33" || containsString(args, "198.51.100.10") {
			t.Fatalf("%s targets %#v; want only the SQL host", id, args)
		}
		if got := module.BatchPrerequisites(); len(got) != 1 || got[0] != "networkhound-scope-validation" {
			t.Fatalf("%s does not wait for the scan: %#v", id, got)
		}
	}
}

func TestMSSQLEnumerationSkipsWhenNoSQLServerWasFound(t *testing.T) {
	runtime := automaticMSSQLRuntime(t)
	empty := filepath.Join(t.TempDir(), "ad_host_service.json")
	if err := os.WriteFile(empty, []byte(`{"nodes":[{"properties":{"ip_addresses":["198.51.100.10"],"open_ports":[445]}}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	runtime.BatchArtifacts[networkhound.AutomaticServiceArtifactKey] = empty
	argsFile := fakeNetExec(t, "")
	err := findModule(t, "mssql-enum-links").Run(context.Background(), runtime, &bytes.Buffer{})
	var skipped modules.SkipError
	if !errors.As(err, &skipped) || !strings.Contains(err.Error(), "TCP/1433") {
		t.Fatalf("Run = %v; want a skip naming TCP/1433", err)
	}
	if _, statErr := os.Stat(argsFile); statErr == nil {
		t.Fatal("NetExec ran against the domain controller although no SQL Server was found")
	}
}

func TestMSSQLManualEndpointsMustBeSQLPort(t *testing.T) {
	module := findModule(t, "mssql-enum-impersonate")
	runtime := &modules.Runtime{ModuleOptions: map[string]map[string]string{module.ID(): {"MSSQL_ENDPOINTS": "198.51.100.33:1433,198.51.100.34"}}}
	targets, err := module.spiderTargets(runtime)
	if err != nil || strings.Join(targets, ",") != "198.51.100.33,198.51.100.34" {
		t.Fatalf("targets=%v err=%v", targets, err)
	}
	runtime.ModuleOptions[module.ID()]["MSSQL_ENDPOINTS"] = "198.51.100.33:445"
	if _, err := module.spiderTargets(runtime); err == nil || !strings.Contains(err.Error(), "TCP/1433") {
		t.Fatalf("non-SQL endpoint accepted: %v", err)
	}
}
