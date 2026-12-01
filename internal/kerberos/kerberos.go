// Package kerberos prepares a Kerberos ticket-cache login: it checks that the
// cache belongs to the assessment account and still holds a valid TGT, learns
// the domain controller's host name, makes sure that name resolves, and writes
// a krb5.conf that sends the realm to the DC. The tools then find the ticket
// and the KDC through KRB5CCNAME and KRB5_CONFIG.
package kerberos

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/jcmturner/gokrb5/v8/credentials"
)

// Session is a prepared Kerberos login.
type Session struct {
	CCache, Krb5Config, DCHost, Realm, Principal string
	Expires                                      time.Time
}

// CCachePath resolves the ticket cache: the given path, else KRB5CCNAME. Only
// file caches are supported; a "FILE:" prefix is accepted.
func CCachePath(given string) (string, error) {
	path := strings.TrimSpace(given)
	if path == "" {
		path = strings.TrimSpace(os.Getenv("KRB5CCNAME"))
	}
	if path == "" {
		return "", fmt.Errorf("no ticket cache: pass --ccache PATH or set KRB5CCNAME")
	}
	if rest, ok := strings.CutPrefix(path, "FILE:"); ok {
		path = rest
	} else if strings.Contains(path, ":") && !strings.HasPrefix(path, "/") {
		return "", fmt.Errorf("only file ticket caches are supported, not %q", path)
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if info, err := os.Stat(absolute); err != nil || !info.Mode().IsRegular() {
		return "", fmt.Errorf("ticket cache %s is not a readable file", absolute)
	}
	return absolute, nil
}

// lookupRootDSE and resolve are replaced in tests.
var (
	lookupRootDSE = readDNSHostName
	resolve       = net.DefaultResolver.LookupHost
	now           = time.Now
)

// Prepare checks the cache and the DC and writes the krb5.conf into stateDir.
// An existing KRB5_CONFIG is kept: the operator's own configuration wins.
func Prepare(ctx context.Context, ccachePath, username, domain, dcAddress, stateDir string) (Session, error) {
	cache, err := credentials.LoadCCache(ccachePath)
	if err != nil {
		return Session{}, fmt.Errorf("read ticket cache %s: %w", ccachePath, err)
	}
	realm := strings.ToUpper(strings.TrimSpace(domain))
	principal := cache.DefaultPrincipal.PrincipalName.PrincipalNameString()
	if !strings.EqualFold(cache.DefaultPrincipal.Realm, realm) {
		return Session{}, fmt.Errorf("the ticket cache belongs to realm %s, not %s", cache.DefaultPrincipal.Realm, realm)
	}
	wanted := username
	if index := strings.IndexAny(wanted, `@\`); index >= 0 {
		if wanted[index] == '@' {
			wanted = wanted[:index]
		} else {
			wanted = wanted[index+1:]
		}
	}
	if !strings.EqualFold(principal, wanted) {
		return Session{}, fmt.Errorf("the ticket cache belongs to %s, not %s", principal, username)
	}
	var expires time.Time
	for _, credential := range cache.Credentials {
		server := credential.Server.PrincipalName.NameString
		if len(server) == 2 && strings.EqualFold(server[0], "krbtgt") && strings.EqualFold(server[1], realm) && credential.EndTime.After(expires) {
			expires = credential.EndTime
		}
	}
	if expires.IsZero() {
		return Session{}, fmt.Errorf("the ticket cache holds no TGT for %s", realm)
	}
	if !expires.After(now()) {
		return Session{}, fmt.Errorf("the TGT in the ticket cache expired at %s", expires.Local().Format(time.DateTime))
	}
	host, dcTime, err := lookupRootDSE(ctx, dcAddress)
	if err != nil {
		return Session{}, fmt.Errorf("read the domain controller's host name from its root DSE: %w", err)
	}
	if err := checkClock(dcTime, now(), dcAddress); err != nil {
		return Session{}, err
	}
	addresses, err := resolve(ctx, host)
	if err != nil || len(addresses) == 0 {
		return Session{}, fmt.Errorf("the domain controller's name %s does not resolve on this host; Kerberos needs it. Add it, for example to /etc/hosts:\n    %s %s %s", host, dcAddress, host, strings.ToLower(domain))
	}
	session := Session{CCache: ccachePath, DCHost: host, Realm: realm, Principal: principal + "@" + realm, Expires: expires}
	if configured := strings.TrimSpace(os.Getenv("KRB5_CONFIG")); configured != "" {
		session.Krb5Config = configured
	} else {
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			return Session{}, err
		}
		session.Krb5Config = filepath.Join(stateDir, "krb5.conf")
		if err := os.WriteFile(session.Krb5Config, []byte(Krb5Conf(realm, strings.ToLower(domain), dcAddress)), 0o600); err != nil {
			return Session{}, err
		}
	}
	return session, nil
}

// Export makes the session visible to the tools PwnFlow starts.
func (s Session) Export() error {
	// A bare path: MIT Kerberos reads it as a file cache, and impacket-based
	// tools open KRB5CCNAME as a path and would not strip a FILE: prefix.
	if err := os.Setenv("KRB5CCNAME", s.CCache); err != nil {
		return err
	}
	return os.Setenv("KRB5_CONFIG", s.Krb5Config)
}

// Krb5Conf sends the realm to the DC by address, so no DNS SRV lookup is
// needed, and maps the domain's names to the realm.
func Krb5Conf(realm, domain, kdc string) string {
	return fmt.Sprintf(`[libdefaults]
  default_realm = %[1]s
  dns_lookup_kdc = false
  dns_lookup_realm = false
  rdns = false
[realms]
  %[1]s = {
    kdc = %[3]s
  }
[domain_realm]
  .%[2]s = %[1]s
  %[2]s = %[1]s
`, realm, domain, kdc)
}

// maxClockSkew is the Kerberos default the domain enforces (five minutes).
// A little margin keeps a borderline clock from passing here and failing in
// every tool.
const maxClockSkew = 4 * time.Minute

// checkClock stops a Kerberos login whose clock is off: every ticket request
// would fail with KRB_AP_ERR_SKEW. A zero dcTime (no currentTime) is not
// checked.
func checkClock(dcTime, local time.Time, dcAddress string) error {
	if dcTime.IsZero() {
		return nil
	}
	skew := local.Sub(dcTime)
	if skew < 0 {
		skew = -skew
	}
	if skew <= maxClockSkew {
		return nil
	}
	return fmt.Errorf("this host's clock differs from the domain controller's by %s; Kerberos allows five minutes. Set the clock from the DC, for example:\n    sudo ntpdate %s    (or: sudo rdate -n %s)", skew.Round(time.Second), dcAddress, dcAddress)
}

// readDNSHostName reads dnsHostName and currentTime from the DC's root DSE,
// which answers without authentication.
func readDNSHostName(ctx context.Context, address string) (string, time.Time, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := ldap.DialURL("ldap://"+net.JoinHostPort(address, "389"), ldap.DialWithDialer(dialer))
	if err != nil {
		return "", time.Time{}, err
	}
	defer conn.Close()
	conn.SetTimeout(10 * time.Second)
	result, err := conn.Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 10, false, "(objectClass=*)", []string{"dnsHostName", "currentTime"}, nil))
	if err != nil {
		return "", time.Time{}, err
	}
	if len(result.Entries) == 0 || result.Entries[0].GetAttributeValue("dnsHostName") == "" {
		return "", time.Time{}, fmt.Errorf("the root DSE has no dnsHostName")
	}
	_ = ctx
	dcTime, _ := parseGeneralizedTime(result.Entries[0].GetAttributeValue("currentTime"))
	return strings.ToLower(result.Entries[0].GetAttributeValue("dnsHostName")), dcTime, nil
}

// parseGeneralizedTime reads AD's currentTime, for example "20261201185810.0Z".
func parseGeneralizedTime(value string) (time.Time, error) {
	value = strings.TrimSpace(value)
	if index := strings.IndexByte(value, '.'); index >= 0 {
		value = value[:index] + "Z"
	}
	return time.Parse("20060102150405Z", value)
}
