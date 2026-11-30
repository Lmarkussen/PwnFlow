package findings

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeMSSQLArtifact(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const mssqlLogin = "MSSQL                    192.0.2.33      1433   SQL01            [+] corp.example\\auditor:Sup3rSecret\n"

func TestMSSQLImpersonationGrants(t *testing.T) {
	path := writeMSSQLArtifact(t, "MSSQL_enum_impersonate.txt", mssqlLogin+
		"ENUM_IMP...              192.0.2.33      1433   SQL01            [+] Users with impersonation rights:\n"+
		"ENUM_IMP...              192.0.2.33      1433   SQL01            [*]   - CORP\\svc_app can impersonate: sa\n"+
		"ENUM_IMP...              192.0.2.33      1433   SQL01            [*]   - reporting can impersonate: etl_user\n"+
		"ENUM_IMP...              192.0.2.34      1433   SQL02            [-] No users with impersonation rights found.\n")
	inputs, err := AnalyzeNetExecMSSQL(context.Background(), path, 1, 2, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(inputs) != 2 {
		t.Fatalf("got %d findings: %+v", len(inputs), inputs)
	}
	bySeverity := map[string]string{}
	for _, input := range inputs {
		if input.FindingType != "mssql_impersonation_grant" || input.AffectedObject != "SQL01" {
			t.Fatalf("unexpected finding %+v", input)
		}
		bySeverity[input.Severity] = input.Title
	}
	if !strings.Contains(bySeverity["high"], "CORP\\svc_app can impersonate sa") || !strings.Contains(bySeverity["medium"], "reporting can impersonate etl_user") {
		t.Fatalf("severity mapping wrong: %#v", bySeverity)
	}
	for _, input := range inputs {
		if strings.Contains(input.EvidenceJSON+input.Description, "Sup3rSecret") {
			t.Fatalf("password in finding: %+v", input)
		}
	}
}

func TestMSSQLLinkedServersSkipTheLocalInstance(t *testing.T) {
	path := writeMSSQLArtifact(t, "MSSQL_enum_links.txt", mssqlLogin+
		"ENUM_LIN...              192.0.2.33      1433   SQL01            [+] Linked servers found:\n"+
		"ENUM_LIN...              192.0.2.33      1433   SQL01            [*]   - SQL01\\SQLEXPRESS\n"+
		"ENUM_LIN...              192.0.2.33      1433   SQL01            [*]   - DB-REMOTE.partner.example\n"+
		"ENUM_LIN...              192.0.2.33      1433   SQL01            [+] Linked servers found:\n"+
		"ENUM_LIN...              192.0.2.33      1433   SQL01            [*] Linked server: DB-REMOTE.partner.example\n"+
		"ENUM_LIN...              192.0.2.33      1433   SQL01            [*]   - Local login: CORP\\svc_app\n"+
		"ENUM_LIN...              192.0.2.33      1433   SQL01            [*]   - Remote login: sa\n")
	inputs, err := AnalyzeNetExecMSSQL(context.Background(), path, 1, 2, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(inputs) != 1 {
		t.Fatalf("got %d findings: %+v", len(inputs), inputs)
	}
	got := inputs[0]
	if got.FindingType != "mssql_linked_server" || got.Severity != "medium" || !strings.Contains(got.Title, "SQL01 -> DB-REMOTE.partner.example") {
		t.Fatalf("unexpected finding %+v", got)
	}
	if !strings.Contains(got.Description, "local CORP\\svc_app, remote sa") {
		t.Fatalf("login mapping missing: %s", got.Description)
	}
}

func TestMSSQLBroadGroupLogins(t *testing.T) {
	path := writeMSSQLArtifact(t, "MSSQL_enum_logins.txt", mssqlLogin+
		"ENUM_LOGINS              192.0.2.33      1433   SQL01            [*] Enumerated logins\n"+
		"ENUM_LOGINS              192.0.2.33      1433   SQL01            Login Name                          Type            Status\n"+
		"ENUM_LOGINS              192.0.2.33      1433   SQL01            ----------                          ----            ------\n"+
		"ENUM_LOGINS              192.0.2.33      1433   SQL01            CORP\\Domain Users                   Windows Group   ENABLED\n"+
		"ENUM_LOGINS              192.0.2.33      1433   SQL01            BUILTIN\\Users                       Windows Group   DISABLED\n"+
		"ENUM_LOGINS              192.0.2.33      1433   SQL01            CORP\\SQL Admins                     Windows Group   ENABLED\n"+
		"ENUM_LOGINS              192.0.2.33      1433   SQL01            sa                                  SQL User        ENABLED\n")
	inputs, err := AnalyzeNetExecMSSQL(context.Background(), path, 1, 2, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(inputs) != 1 || inputs[0].FindingType != "mssql_broad_group_login" || !strings.Contains(inputs[0].Title, `CORP\Domain Users`) {
		t.Fatalf("got %+v", inputs)
	}
}

func TestMSSQLArtifactsAreRoutedForReanalysis(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"MSSQL_enum_impersonate.txt", "MSSQL_enum_links.txt", "MSSQL_enum_logins.txt"} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(mssqlLogin), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := netExecArtifactForExecution("Enumerate", path); got == "" {
			t.Fatalf("%s is not routed for reanalysis", name)
		}
	}
}
