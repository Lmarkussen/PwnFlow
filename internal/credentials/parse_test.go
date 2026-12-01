package credentials

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func recordsByIdentity(records []Record) map[string]Record {
	result := map[string]Record{}
	for _, record := range normalizeAll(records) {
		result[record.Identity()+"|"+string(record.Kind)] = record
	}
	return result
}

func normalizeAll(records []Record) []Record {
	out := make([]Record, 0, len(records))
	for _, record := range records {
		out = append(out, normalizeRecord(record))
	}
	return out
}

func TestParseSnablrExportKeepsPasswordsAndNTHashesWithTheirShareLocation(t *testing.T) {
	path := writeFile(t, "snablr.json", `{"format":"snablr-credentials","version":1,"credentials":[
 {"verification":"confirmed","type":"password","identity":"CORP\\svc_backup","value":"Winter2026!","host":"fs01","share":"IT","path":"scripts/deploy.ps1","modified":"2025-03-01T10:00:00Z"},
 {"verification":"review","type":"nt_hash","identity":"admin@corp.example","value":"8846F7EAEE8FB117AD06BDD830B7586C","host":"fs01","share":"Backup","path":"dump.txt"},
 {"verification":"confirmed","type":"api_key","identity":"svc","value":"x"},
 {"verification":"confirmed","type":"password","identity":"","value":"lonely"}
]}`)
	result := ParseFile(path, time.Now())
	if result.Format != FormatSnablr || result.Read != 2 || result.Skipped != 2 || result.Error != "" {
		t.Fatalf("result = %+v", result)
	}
	records := recordsByIdentity(result.Records)
	password := records[`CORP\svc_backup|password`]
	if password.Secret != "Winter2026!" || password.Sources[0].Location != `\\fs01\IT\scripts\deploy.ps1` || password.Sources[0].Tool != "Snablr" || password.Sources[0].Modified.IsZero() {
		t.Fatalf("password record = %+v", password)
	}
	hash := records[`corp.example\admin|nt-hash`]
	if hash.Secret != "8846f7eaee8fb117ad06bdd830b7586c" || hash.Sources[0].Verification != "review" {
		t.Fatalf("hash record = %+v", hash)
	}
}

func TestParseSecretsdumpOutputSeparatesDomainAndLocalAccounts(t *testing.T) {
	path := writeFile(t, "dc01.txt", `Impacket v0.12.0 - Copyright Fortra, LLC and its affiliated companies

[*] Dumping local SAM hashes (uid:rid:lmhash:nthash)
Administrator:500:aad3b435b51404eeaad3b435b51404ee:11111111111111111111111111111111:::
Guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
[*] Dumping LSA Secrets
[*] $MACHINE.ACC
CORP\DC01$:aes256-cts-hmac-sha1-96:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
CORP\DC01$:plain_password_hex:4142
CORP\DC01$:aad3b435b51404eeaad3b435b51404ee:22222222222222222222222222222222
[*] _SC_MSSQLSERVER
CORP\svc_sql:Sql!Service2026
[*] NL$KM
 0000   01 02 03 04
[*] Dumping cached domain logon information (domain/username:hash)
CORP.EXAMPLE/jdoe:$DCC2$10240#jdoe#abcdef
[*] Dumping Domain Credentials (domain\uid:rid:lmhash:nthash)
[*] Using the DRSUAPI method to get NTDS.DIT secrets
Administrator:500:aad3b435b51404eeaad3b435b51404ee:33333333333333333333333333333333:::
corp.example\jdoe:1104:aad3b435b51404eeaad3b435b51404ee:44444444444444444444444444444444:::
corp.example\jdoe_history0:1104:aad3b435b51404eeaad3b435b51404ee:55555555555555555555555555555555:::
[*] Kerberos keys grabbed
corp.example\jdoe:aes256-cts-hmac-sha1-96:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
corp.example\jdoe:des-cbc-md5:0123456789abcdef
[*] ClearText passwords grabbed
corp.example\legacy:CLEARTEXT:Reversible1
`)
	result := ParseFile(path, time.Now())
	if result.Format != FormatSecretsdump || result.Error != "" {
		t.Fatalf("result = %+v", result)
	}
	records := recordsByIdentity(result.Records)
	want := map[string]string{
		`.\Administrator|nt-hash`:      "", // local, scope checked below
		`CORP\DC01$|aes256`:            strings.Repeat("a", 64),
		`CORP\DC01$|nt-hash`:           strings.Repeat("2", 32),
		`CORP\svc_sql|password`:        "Sql!Service2026",
		`corp.example\jdoe|nt-hash`:    strings.Repeat("4", 32),
		`corp.example\jdoe|aes256`:     strings.Repeat("b", 64),
		`corp.example\legacy|password`: "Reversible1",
	}
	for key, secret := range want {
		record, ok := records[key]
		if !ok {
			t.Fatalf("missing %s in %v", key, keys(records))
		}
		if secret != "" && record.Secret != secret {
			t.Fatalf("%s secret = %q", key, record.Secret)
		}
	}
	local := records[`.\Administrator|nt-hash`]
	if local.Scope != ScopeLocal || local.Secret != strings.Repeat("1", 32) {
		t.Fatalf("SAM administrator = %+v", local)
	}
	// The NTDS Administrator is a domain account even without a domain prefix.
	domainAdmin := 0
	for _, record := range normalizeAll(result.Records) {
		if record.User == "Administrator" && record.Scope == ScopeDomain && record.Secret == strings.Repeat("3", 32) {
			domainAdmin++
		}
		if strings.Contains(record.User, "history") || strings.Contains(record.Secret, "DCC2") || record.User == "Guest" {
			t.Fatalf("unexpected record %+v", record)
		}
	}
	if domainAdmin != 1 {
		t.Fatalf("NTDS Administrator not kept as a domain account: %v", keys(records))
	}
}

func TestParseNetExecSAMOutputNamesTheHost(t *testing.T) {
	path := writeFile(t, "nxc.log", `SMB         192.0.2.15      445    WS01             [*] Windows 10 (name:WS01) (domain:corp.example)
SMB         192.0.2.15      445    WS01             [+] corp.example\operator:Secret (Pwn3d!)
SMB         192.0.2.15      445    WS01             [*] Dumping SAM hashes
SMB         192.0.2.15      445    WS01             Administrator:500:aad3b435b51404eeaad3b435b51404ee:66666666666666666666666666666666:::
SMB         192.0.2.15      445    WS01             [+] Added 1 SAM hashes to the database
`)
	result := ParseFile(path, time.Now())
	if result.Read != 1 {
		t.Fatalf("result = %+v", result)
	}
	record := normalizeAll(result.Records)[0]
	if record.Scope != ScopeLocal || record.Host != "WS01" || record.Identity() != `WS01\Administrator` {
		t.Fatalf("record = %+v", record)
	}
}

func TestParsePotfileReadsRoastedAccountsAndCrackedNTHashes(t *testing.T) {
	path := writeFile(t, "hashcat.potfile", strings.Join([]string{
		`$krb5tgs$23$*svc_web$CORP.EXAMPLE$corp.example/svc_web*$0123456789abcdef0123456789abcdef$` + strings.Repeat("ab", 40) + `:Summer2026`,
		`$krb5asrep$23$nopre@CORP.EXAMPLE:0123456789abcdef0123456789abcdef$` + strings.Repeat("cd", 40) + `:p:ss`,
		`JDOE::CORP:1122334455667788:` + strings.Repeat("e", 32) + `:0101000000:Responder1`,
		strings.Repeat("4", 32) + `:Cracked!`,
		strings.Repeat("7", 32) + `:$HEX[41423a43]`,
	}, "\n")+"\n")
	result := ParseFile(path, time.Now())
	if result.Format != FormatPotfile || result.Read != 3 || len(result.Cracked) != 2 {
		t.Fatalf("result = %+v", result)
	}
	records := recordsByIdentity(result.Records)
	if records[`CORP.EXAMPLE\svc_web|password`].Secret != "Summer2026" {
		t.Fatalf("kerberoast: %v", keys(records))
	}
	if records[`CORP.EXAMPLE\nopre|password`].Secret != "p:ss" {
		t.Fatalf("asrep: %v", keys(records))
	}
	if records[`CORP\JDOE|password`].Secret != "Responder1" {
		t.Fatalf("netntlm: %v", keys(records))
	}
	if result.Cracked[strings.Repeat("7", 32)] != "AB:C" {
		t.Fatalf("$HEX plaintext = %q", result.Cracked[strings.Repeat("7", 32)])
	}
}

func TestParseManualList(t *testing.T) {
	path := writeFile(t, "creds.txt", manualHeader+"\nCORP\\alice\tpassword\tLetMe In\nbob@corp.example\tnt-hash\taad3b435b51404eeaad3b435b51404ee:"+strings.Repeat("8", 32)+"\nbad line\n")
	result := ParseFile(path, time.Now())
	if result.Format != FormatManual || result.Read != 2 || result.Skipped != 1 {
		t.Fatalf("result = %+v", result)
	}
	records := recordsByIdentity(result.Records)
	if records[`CORP\alice|password`].Secret != "LetMe In" || records[`corp.example\bob|nt-hash`].Secret != strings.Repeat("8", 32) {
		t.Fatalf("records = %v", keys(records))
	}
}

func TestUnrecognisedInputIsReported(t *testing.T) {
	result := ParseFile(writeFile(t, "notes.txt", "nothing to see here\n"), time.Now())
	if result.Error == "" || result.Read != 0 {
		t.Fatalf("result = %+v", result)
	}
}

func keys(records map[string]Record) []string {
	var out []string
	for key := range records {
		out = append(out, key)
	}
	return out
}

// The shapes below follow real secretsdump -outputfile and NetExec --lsa
// output: no "[*] _SC_" lines in the .secrets file, the machine NT hash
// ending in ":::", DES keys, DPAPI and NL$KM values, and a bare autologon
// user.
func TestParseRealLSAOutputShapes(t *testing.T) {
	h := func(c string, n int) string { return strings.Repeat(c, n) }
	secrets := writeFile(t, "srv01.secrets", strings.Join([]string{
		`CORP\SRV01$:aes256-cts-hmac-sha1-96:` + h("a", 64),
		`CORP\SRV01$:aes128-cts-hmac-sha1-96:` + h("b", 32),
		`CORP\SRV01$:des-cbc-md5:` + h("c", 16),
		`CORP\SRV01$:plain_password_hex:` + h("d", 240),
		`CORP\SRV01$:aad3b435b51404eeaad3b435b51404ee:` + h("e", 32) + `:::`,
		`CORP\svc_app:Service#Pass1`,
		`autologon:Auto#Pass1`,
		`dpapi_machinekey:0x` + h("f", 40),
		`dpapi_userkey:0x` + h("f", 40),
		`NL$KM:` + h("1", 128),
	}, "\n")+"\n")
	result := ParseFile(secrets, time.Now())
	records := recordsByIdentity(result.Records)
	if result.Read != 5 {
		t.Fatalf("read %d: %v", result.Read, keys(records))
	}
	if records[`CORP\SRV01$|nt-hash`].Secret != h("e", 32) {
		t.Fatalf("machine NT hash missing: %v", keys(records))
	}
	if records[`CORP\svc_app|password`].Secret != "Service#Pass1" {
		t.Fatalf("service password missing: %v", keys(records))
	}
	auto := records[`srv01\autologon|password`]
	if auto.Scope != ScopeLocal || auto.Secret != "Auto#Pass1" {
		t.Fatalf("bare autologon user must stay local: %v", keys(records))
	}

	nxc := writeFile(t, "lsa.log", strings.Join([]string{
		`SMB         192.0.2.20      445    SRV01            [*] Windows Server 2019 (name:SRV01) (domain:corp.example)`,
		`SMB         192.0.2.20      445    SRV01            [+] corp.example\operator:Operator#1 (Pwn3d!)`,
		`SMB         192.0.2.20      445    SRV01            [*] Dumping LSA secrets`,
		`SMB         192.0.2.20      445    SRV01            CORP\SRV01$:aad3b435b51404eeaad3b435b51404ee:` + h("e", 32) + `:::`,
		`SMB         192.0.2.20      445    SRV01            autologon:Auto#Pass1`,
		`SMB         192.0.2.20      445    SRV01            dpapi_machinekey:` + h("f", 40),
		`SMB         192.0.2.20      445    SRV01            [+] Dumped 3 LSA secrets to /tmp/x.secrets`,
	}, "\n")+"\n")
	result = ParseFile(nxc, time.Now())
	records = recordsByIdentity(result.Records)
	if result.Read != 2 || records[`SRV01\autologon|password`].Scope != ScopeLocal || records[`CORP\SRV01$|nt-hash`].Secret == "" {
		t.Fatalf("NetExec LSA: read %d, %v", result.Read, keys(records))
	}
	for _, record := range result.Records {
		if strings.Contains(record.Secret, "Operator#1") {
			t.Fatal("the operator's own login line was imported")
		}
	}

	empty := ParseFile(writeFile(t, "dc.ntds.cleartext", ""), time.Now())
	if empty.Error != "" || empty.Format != "empty" {
		t.Fatalf("empty file = %+v", empty)
	}
}
