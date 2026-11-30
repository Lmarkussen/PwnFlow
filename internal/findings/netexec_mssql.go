package findings

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/pwnflow/pwnflow/internal/storage"
)

// NetExec MSSQL enumeration artifacts. Each runs against every SQL Server the
// batch found, so a file carries several hosts.
const (
	mssqlImpersonateArtifact = "mssql_enum_impersonate.txt"
	mssqlLinksArtifact       = "mssql_enum_links.txt"
	mssqlLoginsArtifact      = "mssql_enum_logins.txt"
)

func isNetExecMSSQLArtifact(path string) bool {
	switch strings.ToLower(filepath.Base(path)) {
	case mssqlImpersonateArtifact, mssqlLinksArtifact, mssqlLoginsArtifact:
		return true
	}
	return false
}

var (
	// enum_impersonate: "  - <grantee> can impersonate: <target>"
	mssqlImpersonationLine = regexp.MustCompile(`^\[\*\]\s+-\s+(.+?)\s+can impersonate:\s+(.+?)\s*$`)
	// enum_links: "  - <server>" after "Linked servers found:", and, for a
	// sysadmin, "Linked server: <server>" with its login mapping below it.
	mssqlLinkLine        = regexp.MustCompile(`^\[\*\]\s+-\s+(\S.*?)\s*$`)
	mssqlLinkMappingHead = regexp.MustCompile(`^\[\*\]\s+Linked server:\s+(.+?)\s*$`)
	mssqlLinkMappingRow  = regexp.MustCompile(`^\[\*\]\s+-\s+(Local|Remote) login:\s+(.*?)\s*$`)
	// enum_logins table row: name, type, status.
	mssqlLoginRow = regexp.MustCompile(`^(.+?)\s+(SQL User|Domain User|Local User|Windows Group|Certificate Login|Asymmetric Key Login)\s+(ENABLED|DISABLED)$`)
)

// mssqlBroadGroups are Windows principals that hold every domain user (or
// everyone). A login for one of them lets any domain account connect.
var mssqlBroadGroups = map[string]bool{
	"domain users":        true,
	"authenticated users": true,
	"everyone":            true,
	"users":               true,
	"domain computers":    true,
}

func mssqlBroadGroup(login string) bool {
	name := strings.ToLower(strings.TrimSpace(login))
	if index := strings.LastIndex(name, `\`); index >= 0 {
		name = name[index+1:]
	}
	return mssqlBroadGroups[name]
}

// AnalyzeNetExecMSSQL reads the enum_impersonate, enum_links and enum_logins
// results. Impersonation grants and linked servers are the relationships SQL
// Server privilege escalation and lateral movement follow; a login for a group
// such as Domain Users means every domain account reaches the instance. Only
// what the module listed is reported; nothing is executed on the server.
func AnalyzeNetExecMSSQL(ctx context.Context, artifactPath string, assessmentID, executionID int64, now time.Time) ([]storage.FindingInput, error) {
	file, err := os.Open(artifactPath)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	kind := strings.ToLower(filepath.Base(artifactPath))
	var result []storage.FindingInput
	seen := map[string]bool{}
	emit := func(input storage.FindingInput) {
		result = appendUniqueNetExecSecurity(result, seen, input)
	}

	type link struct {
		target, port, host, server string
		local, remote              []string
		line                       int
	}
	var links []*link
	linkIndex := map[string]*link{}
	var mapping *link
	findLink := func(target, port, host, server string, line int) *link {
		key := strings.ToLower(target + ":" + port + "|" + server)
		if existing, ok := linkIndex[key]; ok {
			return existing
		}
		entry := &link{target: target, port: port, host: host, server: server, line: line}
		linkIndex[key] = entry
		links = append(links, entry)
		return entry
	}

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		columns := netExecLogLine.FindStringSubmatch(netExecANSI.ReplaceAllString(scanner.Text(), ""))
		if len(columns) != 6 {
			continue
		}
		label, target, port, host := strings.ToUpper(columns[1]), columns[2], columns[3], columns[4]
		message := strings.TrimSpace(columns[5])
		identity := strings.ToLower(target) + ":" + port
		ref := fmt.Sprintf("line:%d", lineNumber)
		switch {
		case kind == mssqlImpersonateArtifact && strings.HasPrefix(label, "ENUM_IMP"):
			match := mssqlImpersonationLine.FindStringSubmatch(message)
			if match == nil {
				continue
			}
			grantee, granted := match[1], match[2]
			severity := "medium"
			scope := "the login " + granted
			if strings.EqualFold(granted, "sa") || strings.EqualFold(granted, "any login") {
				severity = "high"
				if strings.EqualFold(granted, "any login") {
					scope = "any login on the instance, including every sysadmin"
				} else {
					scope = "sa, the built-in sysadmin login"
				}
			}
			emit(storage.FindingInput{
				FindingKey: stableNetExecSecurityKey(assessmentID, "mssql-impersonation", identity+"|"+strings.ToLower(grantee)+"|"+strings.ToLower(granted)), AssessmentID: assessmentID,
				SourceTool: "NetExec (nxc)", SourceExecution: executionID, FindingType: "mssql_impersonation_grant",
				Title:       fmt.Sprintf("SQL impersonation: %s can impersonate %s on %s", grantee, granted, host),
				Description: fmt.Sprintf("SQL Server %s (%s:%s) grants %s IMPERSONATE on %s. EXECUTE AS LOGIN then runs statements with that login's server roles and permissions. The grant was listed from sys.server_permissions; nothing was executed.", host, target, port, grantee, scope),
				Severity:    severity, Confidence: "explicit-module-result", AffectedObjectID: identity, AffectedObject: host,
				EvidenceJSON: mustMarshalNetExecSecurity(map[string]any{"protocol": "MSSQL", "target": target, "port": port, "host": host, "grantee": grantee, "impersonates": granted}),
				ArtifactPath: artifactPath, ArtifactRef: ref, ObservedAt: now, Status: "open", ParserVersion: netExecSecurityParserVersion,
			})
		case kind == mssqlLinksArtifact && strings.HasPrefix(label, "ENUM_LIN"):
			if match := mssqlLinkMappingHead.FindStringSubmatch(message); match != nil {
				mapping = findLink(target, port, host, match[1], lineNumber)
				continue
			}
			if match := mssqlLinkMappingRow.FindStringSubmatch(message); match != nil {
				if mapping != nil && strings.EqualFold(mapping.target, target) && match[2] != "" && match[2] != "None" {
					if match[1] == "Local" {
						mapping.local = append(mapping.local, match[2])
					} else {
						mapping.remote = append(mapping.remote, match[2])
					}
				}
				continue
			}
			if match := mssqlLinkLine.FindStringSubmatch(message); match != nil {
				mapping = nil
				findLink(target, port, host, match[1], lineNumber)
			}
		case kind == mssqlLoginsArtifact && strings.HasPrefix(label, "ENUM_LOG"):
			match := mssqlLoginRow.FindStringSubmatch(message)
			if match == nil {
				continue
			}
			login, loginType, status := strings.TrimSpace(match[1]), match[2], match[3]
			if loginType != "Windows Group" || status != "ENABLED" || !mssqlBroadGroup(login) {
				continue
			}
			emit(storage.FindingInput{
				FindingKey: stableNetExecSecurityKey(assessmentID, "mssql-broad-login", identity+"|"+strings.ToLower(login)), AssessmentID: assessmentID,
				SourceTool: "NetExec (nxc)", SourceExecution: executionID, FindingType: "mssql_broad_group_login",
				Title:       fmt.Sprintf("SQL Server login for %s on %s", login, host),
				Description: fmt.Sprintf("SQL Server %s (%s:%s) has an enabled login for the Windows group %s, so every member - in practice any domain account - can connect and use whatever that login and the public role are granted. Listed from sys.server_principals.", host, target, port, login),
				Severity:    "medium", Confidence: "explicit-module-result", AffectedObjectID: identity, AffectedObject: host,
				EvidenceJSON: mustMarshalNetExecSecurity(map[string]any{"protocol": "MSSQL", "target": target, "port": port, "host": host, "login": login, "login_type": loginType, "status": status}),
				ArtifactPath: artifactPath, ArtifactRef: ref, ObservedAt: now, Status: "open", ParserVersion: netExecSecurityParserVersion,
			})
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	for _, entry := range links {
		if mssqlLinkIsSelf(entry.server, entry.host, entry.target) {
			continue
		}
		identity := strings.ToLower(entry.target) + ":" + entry.port
		description := fmt.Sprintf("SQL Server %s (%s:%s) has a linked server %s. Queries sent through the link run on %s under the link's login mapping, which often differs from - and can exceed - the caller's own rights.", entry.host, entry.target, entry.port, entry.server, entry.server)
		evidence := map[string]any{"protocol": "MSSQL", "target": entry.target, "port": entry.port, "host": entry.host, "linked_server": entry.server}
		if len(entry.local) > 0 || len(entry.remote) > 0 {
			description += fmt.Sprintf(" Login mapping: local %s, remote %s.", mssqlJoinOrNone(entry.local), mssqlJoinOrNone(entry.remote))
			evidence["local_logins"] = entry.local
			evidence["remote_logins"] = entry.remote
		}
		emit(storage.FindingInput{
			FindingKey: stableNetExecSecurityKey(assessmentID, "mssql-linked-server", identity+"|"+strings.ToLower(entry.server)), AssessmentID: assessmentID,
			SourceTool: "NetExec (nxc)", SourceExecution: executionID, FindingType: "mssql_linked_server",
			Title:       fmt.Sprintf("Linked SQL Server: %s -> %s", entry.host, entry.server),
			Description: description, Severity: "medium", Confidence: "explicit-module-result",
			AffectedObjectID: identity, AffectedObject: entry.host,
			EvidenceJSON: mustMarshalNetExecSecurity(evidence), ArtifactPath: artifactPath, ArtifactRef: fmt.Sprintf("line:%d", entry.line),
			ObservedAt: now, Status: "open", ParserVersion: netExecSecurityParserVersion,
		})
	}
	return result, nil
}

// mssqlLinkIsSelf reports the instance's own entry: sp_linkedservers always
// lists the local server (as HOST or HOST\INSTANCE).
func mssqlLinkIsSelf(server, host, target string) bool {
	name := strings.ToLower(strings.TrimSpace(server))
	if index := strings.IndexAny(name, `\,`); index >= 0 {
		name = name[:index]
	}
	if name == strings.ToLower(target) {
		return true
	}
	if dot := strings.Index(name, "."); dot >= 0 {
		name = name[:dot]
	}
	return name == strings.ToLower(host)
}

func mssqlJoinOrNone(values []string) string {
	if len(values) == 0 {
		return "none listed"
	}
	return strings.Join(values, ", ")
}
