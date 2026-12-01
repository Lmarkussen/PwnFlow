package credentials

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Format names of the inputs PwnFlow reads.
const (
	FormatSnablr      = "snablr"
	FormatSecretsdump = "secretsdump"
	FormatPotfile     = "hashcat potfile"
	FormatManual      = "manual"
)

// maxInputBytes bounds one imported file.
const maxInputBytes = 256 << 20

// Import is what one input file yielded.
type Import struct {
	Input   string   `json:"input"`
	Format  string   `json:"format"`
	Records []Record `json:"-"`
	// Cracked maps NT hashes to the passwords a potfile recovered for them;
	// ApplyCracked turns them into password records for the accounts the
	// store holds the hash of.
	Cracked map[string]string `json:"-"`
	// Read counts the credentials read, Skipped those PwnFlow cannot use
	// (other secret types, cached domain hashes, missing account names).
	Read    int      `json:"read"`
	Skipped int      `json:"skipped"`
	Notes   []string `json:"notes,omitempty"`
	Error   string   `json:"error,omitempty"`
}

// ParseFile reads one input file and recognises its format from its content.
func ParseFile(path string, now time.Time) Import {
	result := Import{Input: path}
	info, err := os.Stat(path)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	if !info.Mode().IsRegular() {
		result.Error = "not a regular file"
		return result
	}
	if info.Size() > maxInputBytes {
		result.Error = "file is larger than 256 MiB"
		return result
	}
	data, err := os.ReadFile(path)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	source := Source{Input: path, Location: path, Modified: info.ModTime().UTC(), Imported: now.UTC()}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		// secretsdump writes empty .cleartext/.kerberos files when there is
		// nothing of that kind; that is not an error.
		result.Format = "empty"
		result.Notes = append(result.Notes, "file is empty")
		return result
	}
	switch {
	case bytes.HasPrefix(trimmed, []byte("{")):
		parseSnablr(&result, trimmed, source)
	case bytes.HasPrefix(trimmed, []byte(manualHeader)):
		parseManual(&result, data, source)
	case looksLikePotfile(data):
		parsePotfile(&result, data, source)
	default:
		parseSecretsdump(&result, data, source, filepath.Base(path))
	}
	if result.Format == "" {
		result.Format = "unknown"
	}
	if result.Error == "" && result.Read == 0 && result.Skipped == 0 && len(result.Cracked) == 0 {
		result.Error = "no credentials recognised (supported: Snablr credential export, secretsdump/NetExec dump output, hashcat potfile, PwnFlow manual list)"
	}
	return result
}

// ---- Snablr -------------------------------------------------------------

// snablrExport is the credential export written by `snablr find --credentials`.
type snablrExport struct {
	Format      string `json:"format"`
	Version     int    `json:"version"`
	Credentials []struct {
		Verification string    `json:"verification"`
		Type         string    `json:"type"`
		Identity     string    `json:"identity"`
		Domain       string    `json:"domain"`
		Value        string    `json:"value"`
		Host         string    `json:"host"`
		Share        string    `json:"share"`
		Path         string    `json:"path"`
		Modified     time.Time `json:"modified"`
	} `json:"credentials"`
}

func parseSnablr(result *Import, data []byte, source Source) {
	var export snablrExport
	if err := json.Unmarshal(data, &export); err != nil {
		result.Error = "JSON input is not a Snablr credential export: " + err.Error()
		return
	}
	if export.Format != "snablr-credentials" {
		result.Error = "JSON input is not a Snablr credential export (create one with `snablr find --credentials FILE`)"
		return
	}
	result.Format = FormatSnablr
	if export.Version != 1 {
		result.Notes = append(result.Notes, fmt.Sprintf("Snablr export version %d is newer than this PwnFlow reads; fields may be missing", export.Version))
	}
	for _, credential := range export.Credentials {
		var kind Kind
		value := credential.Value
		switch strings.ToLower(strings.TrimSpace(credential.Type)) {
		case "password", "passwd", "pwd", "passord":
			kind = KindPassword
		case "nt_hash":
			kind, value = KindNTHash, strings.ToLower(strings.TrimSpace(value))
			if !isHex(value, 32) {
				result.Skipped++
				continue
			}
		default:
			result.Skipped++
			continue
		}
		if strings.TrimSpace(credential.Identity) == "" || value == "" {
			result.Skipped++
			continue
		}
		src := source
		src.Tool = "Snablr"
		src.Verification = credential.Verification
		src.Location = snablrLocation(credential.Host, credential.Share, credential.Path)
		src.Modified = credential.Modified.UTC()
		result.Records = append(result.Records, Record{Kind: kind, User: credential.Identity, Domain: credential.Domain, Secret: value, Scope: ScopeDomain, Sources: []Source{src}})
		result.Read++
	}
}

func snablrLocation(host, share, path string) string {
	path = strings.TrimLeft(strings.ReplaceAll(path, "/", `\`), `\`)
	switch {
	case host == "":
		return path
	case share == "":
		return `\\` + host + `\` + path
	}
	return `\\` + host + `\` + share + `\` + path
}

// ---- manual list --------------------------------------------------------

const manualHeader = "# pwnflow-credentials"

// parseManual reads the operator's own list: after the header line, one
// credential per line as IDENTITY<TAB>KIND<TAB>SECRET, KIND being password,
// nt-hash, aes256 or aes128.
func parseManual(result *Import, data []byte, source Source) {
	result.Format = FormatManual
	source.Tool = "manual"
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	line := 0
	for scanner.Scan() {
		line++
		text := strings.TrimRight(scanner.Text(), "\r")
		if strings.TrimSpace(text) == "" || strings.HasPrefix(strings.TrimSpace(text), "#") {
			continue
		}
		fields := strings.SplitN(text, "\t", 3)
		if len(fields) != 3 {
			result.Skipped++
			result.Notes = append(result.Notes, fmt.Sprintf("line %d: expected IDENTITY<TAB>KIND<TAB>SECRET", line))
			continue
		}
		kind := Kind(strings.ToLower(strings.TrimSpace(fields[1])))
		secret := fields[2]
		switch kind {
		case KindPassword:
		case KindNTHash:
			secret = strings.ToLower(strings.TrimSpace(secret))
			if parts := strings.Split(secret, ":"); len(parts) == 2 {
				secret = parts[1]
			}
			if !isHex(secret, 32) {
				result.Skipped++
				continue
			}
		case KindAES256, KindAES128:
			want := 64
			if kind == KindAES128 {
				want = 32
			}
			secret = strings.ToLower(strings.TrimSpace(secret))
			if !isHex(secret, want) {
				result.Skipped++
				continue
			}
		default:
			result.Skipped++
			result.Notes = append(result.Notes, fmt.Sprintf("line %d: unknown kind %q", line, fields[1]))
			continue
		}
		src := source
		src.Location = fmt.Sprintf("%s:%d", source.Input, line)
		result.Records = append(result.Records, Record{Kind: kind, User: strings.TrimSpace(fields[0]), Secret: secret, Scope: ScopeDomain, Sources: []Source{src}})
		result.Read++
	}
}

// ---- hashcat potfile ----------------------------------------------------

var (
	potNT = regexp.MustCompile(`^([0-9a-fA-F]{32}):(.*)$`)
	// Kerberos hashes contain '$' and ':' themselves; the hash ends with
	// its long hex encrypted part, after which hashcat writes the password.
	potKerberos = regexp.MustCompile(`^(\$krb5(?:tgs|asrep)\$.*?\$[0-9a-fA-F]{32,}):(.*)$`)
	potNetNTLM  = regexp.MustCompile(`^([^:]+)::([^:]*):(?:[0-9a-fA-F]{16}:[0-9a-fA-F]{32}:[0-9a-fA-F]+|[0-9a-fA-F]{48}:[0-9a-fA-F]{48}:[0-9a-fA-F]{16}):(.*)$`)
)

func looksLikePotfile(data []byte) bool {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	lines, matched := 0, 0
	for scanner.Scan() && lines < 50 {
		text := strings.TrimRight(scanner.Text(), "\r")
		if strings.TrimSpace(text) == "" {
			continue
		}
		lines++
		if potNT.MatchString(text) || potKerberos.MatchString(text) || potNetNTLM.MatchString(text) {
			matched++
		}
	}
	return lines > 0 && matched*2 > lines
}

func parsePotfile(result *Import, data []byte, source Source) {
	result.Format = FormatPotfile
	result.Cracked = map[string]string{}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	line := 0
	for scanner.Scan() {
		line++
		text := strings.TrimRight(scanner.Text(), "\r")
		if strings.TrimSpace(text) == "" {
			continue
		}
		src := source
		src.Location = fmt.Sprintf("%s:%d", source.Input, line)
		if match := potKerberos.FindStringSubmatch(text); match != nil {
			user, realm := kerberosHashAccount(match[1])
			if user == "" {
				result.Skipped++
				continue
			}
			src.Tool = "hashcat potfile (cracked Kerberos hash)"
			result.Records = append(result.Records, Record{Kind: KindPassword, User: user, Domain: realm, Secret: decodeHashcatPlain(match[2]), Scope: ScopeDomain, Sources: []Source{src}})
			result.Read++
			continue
		}
		if match := potNetNTLM.FindStringSubmatch(text); match != nil {
			src.Tool = "hashcat potfile (cracked NetNTLM)"
			result.Records = append(result.Records, Record{Kind: KindPassword, User: match[1], Domain: match[2], Secret: decodeHashcatPlain(match[3]), Scope: ScopeDomain, Sources: []Source{src}})
			result.Read++
			continue
		}
		if match := potNT.FindStringSubmatch(text); match != nil {
			result.Cracked[strings.ToLower(match[1])] = decodeHashcatPlain(match[2])
			continue
		}
		result.Skipped++
	}
}

// kerberosHashAccount reads the account from a hashcat Kerberos hash:
// $krb5tgs$23$*user$realm$spn*$..., $krb5tgs$18$user$realm$*spn*$...,
// $krb5asrep$23$user@realm:... and $krb5asrep$18$user$realm$....
func kerberosHashAccount(hash string) (user, realm string) {
	parts := strings.SplitN(hash, "$", 4)
	if len(parts) < 4 {
		return "", ""
	}
	rest := parts[3]
	if strings.HasPrefix(parts[1], "krb5asrep") {
		if at := strings.IndexByte(rest, ':'); at > 0 && strings.Contains(rest[:at], "@") {
			user, realm = SplitIdentity(rest[:at])
			return user, realm
		}
	}
	rest = strings.TrimPrefix(rest, "*")
	fields := strings.SplitN(rest, "$", 3)
	if len(fields) < 2 {
		return "", ""
	}
	return fields[0], fields[1]
}

func decodeHashcatPlain(plain string) string {
	if strings.HasPrefix(plain, "$HEX[") && strings.HasSuffix(plain, "]") {
		if decoded, err := hex.DecodeString(plain[5 : len(plain)-1]); err == nil {
			return string(decoded)
		}
	}
	return plain
}

// ApplyCracked adds a password record for every NT hash record whose hash a
// potfile cracked.
func (s *Store) ApplyCracked(cracked map[string]string, source Source) int {
	if len(cracked) == 0 {
		return 0
	}
	var records []Record
	for _, record := range s.Records {
		if record.Kind != KindNTHash {
			continue
		}
		password, ok := cracked[record.Secret]
		if !ok {
			continue
		}
		src := source
		src.Tool = "hashcat potfile (cracked NT hash)"
		records = append(records, Record{Kind: KindPassword, User: record.User, Domain: record.Domain, Host: record.Host, Scope: record.Scope, Secret: password, Sources: append([]Source{src}, record.Sources...)})
	}
	return s.Add(records)
}

// ---- secretsdump / NetExec dump output ----------------------------------

type dumpSection int

const (
	sectionUnknown dumpSection = iota
	sectionSAM
	sectionNTDS
	sectionLSA
)

var (
	nxcPrefix   = regexp.MustCompile(`^(?:SMB|LDAP|WINRM|WMI|MSSQL|RDP|SSH)\s+\S+\s+\d+\s+(\S+)\s+(.*)$`)
	dumpHash    = regexp.MustCompile(`^(.+?):(\d+):([0-9a-fA-F]{32}):([0-9a-fA-F]{32}):::`)
	dumpKey     = regexp.MustCompile(`^(.+?):(aes256-cts-hmac-sha1-96|aes128-cts-hmac-sha1-96):([0-9a-fA-F]+)\s*$`)
	dumpClear   = regexp.MustCompile(`^(.+?):CLEARTEXT:(.*)$`)
	dumpMachine = regexp.MustCompile(`^(.+\$):[0-9a-fA-F]{32}:([0-9a-fA-F]{32})(?::::)?\s*$`)
	dumpLSAPair = regexp.MustCompile(`^([^:\s]+):(.+)$`)
	history     = regexp.MustCompile(`(?i)_history\d+$`)
)

func parseSecretsdump(result *Import, data []byte, source Source, name string) {
	lower := strings.ToLower(name)
	section := sectionUnknown
	switch {
	case strings.HasSuffix(lower, ".sam"):
		section = sectionSAM
	case strings.Contains(lower, ".ntds"):
		section = sectionNTDS
	case strings.HasSuffix(lower, ".secrets"):
		section = sectionLSA
	}
	fileHost := ""
	if section == sectionSAM || section == sectionLSA {
		fileHost = strings.TrimSuffix(name, filepath.Ext(name))
	}
	source.Tool = "secretsdump"
	lsaSecret := ""
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	for scanner.Scan() {
		text := strings.TrimRight(scanner.Text(), "\r")
		host := fileHost
		if match := nxcPrefix.FindStringSubmatch(text); match != nil {
			host, text = match[1], match[2]
			source.Tool = "NetExec dump"
		}
		text = strings.TrimSpace(text)
		header := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(text, "[*]"), "[+]"))
		lowerHeader := strings.ToLower(header)
		switch {
		case strings.HasPrefix(text, "[*]") || strings.HasPrefix(text, "[+]"):
			switch {
			case strings.Contains(lowerHeader, "sam hashes"), strings.Contains(lowerHeader, "dumping sam"):
				section = sectionSAM
			case strings.Contains(lowerHeader, "domain credentials"), strings.Contains(lowerHeader, "dumping the ntds"), strings.Contains(lowerHeader, "kerberos keys"), strings.Contains(lowerHeader, "cleartext passwords"):
				section = sectionNTDS
			case strings.Contains(lowerHeader, "lsa secrets"):
				section = sectionLSA
			}
			if section == sectionLSA && !strings.Contains(lowerHeader, "lsa secrets") {
				lsaSecret = header
			}
			continue
		case text == "":
			continue
		}
		src := source
		src.Location = source.Input
		if host != "" && (section == sectionSAM || section == sectionLSA) {
			src.Location = source.Input + " (" + host + ")"
		}
		if match := dumpHash.FindStringSubmatch(text); match != nil {
			identity, rid, nt := match[1], match[2], strings.ToLower(match[4])
			if history.MatchString(identity) {
				continue
			}
			if nt == EmptyNTHash {
				result.Skipped++
				continue
			}
			record := Record{Kind: KindNTHash, User: identity, Secret: nt, Scope: ScopeDomain, Sources: []Source{src}}
			_, domain := SplitIdentity(identity)
			if section == sectionSAM || (section == sectionUnknown && domain == "" && ridBelow1000(rid)) {
				record.Scope, record.Host = ScopeLocal, host
			}
			result.Records = append(result.Records, record)
			result.Read++
			continue
		}
		if match := dumpKey.FindStringSubmatch(text); match != nil {
			kind, want := KindAES256, 64
			if strings.HasPrefix(match[2], "aes128") {
				kind, want = KindAES128, 32
			}
			if !isHex(match[3], want) {
				result.Skipped++
				continue
			}
			result.Records = append(result.Records, Record{Kind: kind, User: match[1], Secret: match[3], Scope: ScopeDomain, Sources: []Source{src}})
			result.Read++
			continue
		}
		if match := dumpClear.FindStringSubmatch(text); match != nil {
			result.Records = append(result.Records, Record{Kind: KindPassword, User: match[1], Secret: match[2], Scope: ScopeDomain, Sources: []Source{src}})
			result.Read++
			continue
		}
		if section == sectionLSA {
			lowerText := strings.ToLower(text)
			if strings.Contains(text, "$DCC2$") || strings.Contains(lowerText, ":plain_password_hex:") || strings.Contains(lowerText, ":des-cbc-md5:") ||
				strings.HasPrefix(lowerText, "dpapi_") || strings.HasPrefix(text, "NL$KM") || strings.HasPrefix(lsaSecret, "NL$KM") || strings.HasPrefix(lsaSecret, "DPAPI") {
				result.Skipped++
				continue
			}
			if match := dumpMachine.FindStringSubmatch(text); match != nil {
				result.Records = append(result.Records, Record{Kind: KindNTHash, User: match[1], Secret: strings.ToLower(match[2]), Scope: ScopeDomain, Sources: []Source{src}})
				result.Read++
				continue
			}
			// A stored service or autologon password: DOMAIN\user:password
			// (or user@domain). Output files carry no "[*] _SC_..." line, so
			// the pair alone decides. A bare user name has no domain to
			// match: it is kept as a local account of the host, never tried
			// against the domain.
			if match := dumpLSAPair.FindStringSubmatch(text); match != nil {
				if lsaSecret != "" {
					src.Location += " (LSA " + lsaSecret + ")"
				}
				record := Record{Kind: KindPassword, User: match[1], Secret: match[2], Scope: ScopeDomain, Sources: []Source{src}}
				if _, domain := SplitIdentity(match[1]); domain == "" {
					record.Scope, record.Host = ScopeLocal, host
				}
				result.Records = append(result.Records, record)
				result.Read++
				continue
			}
		}
		if strings.Contains(text, "$DCC2$") {
			result.Skipped++
		}
	}
	if result.Read > 0 || result.Skipped > 0 {
		result.Format = FormatSecretsdump
	}
}

func ridBelow1000(rid string) bool {
	return len(rid) < 4
}

func isHex(value string, length int) bool {
	if len(value) != length {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
