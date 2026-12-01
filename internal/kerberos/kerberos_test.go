package kerberos

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeCCache writes a minimal version 4 ticket cache for client@realm with
// one credential for server (krbtgt/REALM for a TGT) ending at end.
func writeCCache(t *testing.T, client, realm string, server []string, end time.Time) string {
	t.Helper()
	var b bytes.Buffer
	u32 := func(v uint32) { _ = binary.Write(&b, binary.BigEndian, v) }
	u16 := func(v uint16) { _ = binary.Write(&b, binary.BigEndian, v) }
	data := func(s string) { u32(uint32(len(s))); b.WriteString(s) }
	principal := func(names []string) {
		u32(1)
		u32(uint32(len(names)))
		data(realm)
		for _, name := range names {
			data(name)
		}
	}
	b.Write([]byte{5, 4})
	u16(0)
	principal([]string{client})
	principal([]string{client})
	principal(server)
	u16(18)
	data("0123456789abcdef0123456789abcdef")
	for _, at := range []time.Time{end.Add(-time.Hour), end.Add(-time.Hour), end, end} {
		u32(uint32(at.Unix()))
	}
	b.WriteByte(0)
	b.Write([]byte{0, 0, 0, 0})
	u32(0)
	u32(0)
	data("ticket")
	data("")
	path := filepath.Join(t.TempDir(), "user.ccache")
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// dcClock is the DC time stubDC reports; zero skips the clock check.
var dcClock time.Time

func stubDC(t *testing.T, host string, resolves bool) {
	t.Helper()
	oldLookup, oldResolve := lookupRootDSE, resolve
	t.Cleanup(func() { lookupRootDSE, resolve = oldLookup, oldResolve })
	lookupRootDSE = func(context.Context, string) (string, time.Time, error) { return host, dcClock, nil }
	resolve = func(context.Context, string) ([]string, error) {
		if resolves {
			return []string{"198.51.100.10"}, nil
		}
		return nil, errors.New("no such host")
	}
}

func TestPrepareChecksTheCacheAndWritesKrb5Conf(t *testing.T) {
	t.Setenv("KRB5_CONFIG", "")
	stubDC(t, "dc01.corp.example", true)
	cache := writeCCache(t, "audituser", "CORP.EXAMPLE", []string{"krbtgt", "CORP.EXAMPLE"}, time.Now().Add(8*time.Hour))
	state := t.TempDir()
	session, err := Prepare(context.Background(), cache, "AuditUser", "corp.example", "198.51.100.10", state)
	if err != nil {
		t.Fatal(err)
	}
	if session.DCHost != "dc01.corp.example" || session.Principal != "audituser@CORP.EXAMPLE" {
		t.Fatalf("session %+v", session)
	}
	conf, err := os.ReadFile(session.Krb5Config)
	if err != nil || !strings.Contains(string(conf), "kdc = 198.51.100.10") || !strings.Contains(string(conf), "default_realm = CORP.EXAMPLE") {
		t.Fatalf("krb5.conf %q, %v", conf, err)
	}
	if err := session.Export(); err != nil || os.Getenv("KRB5CCNAME") != cache || os.Getenv("KRB5_CONFIG") != session.Krb5Config {
		t.Fatalf("export: %v %q %q", err, os.Getenv("KRB5CCNAME"), os.Getenv("KRB5_CONFIG"))
	}
}

func TestPrepareRefusesWhatWouldFailLater(t *testing.T) {
	t.Setenv("KRB5_CONFIG", "")
	valid := time.Now().Add(time.Hour)
	cases := map[string]struct {
		cache    func(*testing.T) string
		resolves bool
		want     string
	}{
		"other account": {func(t *testing.T) string {
			return writeCCache(t, "someone", "CORP.EXAMPLE", []string{"krbtgt", "CORP.EXAMPLE"}, valid)
		}, true, "belongs to someone"},
		"other realm": {func(t *testing.T) string {
			return writeCCache(t, "audituser", "OTHER.EXAMPLE", []string{"krbtgt", "OTHER.EXAMPLE"}, valid)
		}, true, "realm OTHER.EXAMPLE"},
		"expired": {func(t *testing.T) string {
			return writeCCache(t, "audituser", "CORP.EXAMPLE", []string{"krbtgt", "CORP.EXAMPLE"}, time.Now().Add(-time.Minute))
		}, true, "expired"},
		"no TGT": {func(t *testing.T) string {
			return writeCCache(t, "audituser", "CORP.EXAMPLE", []string{"cifs", "fs01"}, valid)
		}, true, "no TGT"},
		"unresolvable": {func(t *testing.T) string {
			return writeCCache(t, "audituser", "CORP.EXAMPLE", []string{"krbtgt", "CORP.EXAMPLE"}, valid)
		}, false, "198.51.100.10 dc01.corp.example corp.example"},
	}
	for name, c := range cases {
		stubDC(t, "dc01.corp.example", c.resolves)
		_, err := Prepare(context.Background(), c.cache(t), "audituser", "corp.example", "198.51.100.10", t.TempDir())
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestCCachePath(t *testing.T) {
	file := filepath.Join(t.TempDir(), "c")
	if err := os.WriteFile(file, []byte{5, 4}, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KRB5CCNAME", "FILE:"+file)
	if got, err := CCachePath(""); err != nil || got != file {
		t.Fatalf("from KRB5CCNAME: %q %v", got, err)
	}
	t.Setenv("KRB5CCNAME", "KEYRING:persistent:1000")
	if _, err := CCachePath(""); err == nil {
		t.Fatal("a keyring cache was accepted")
	}
	t.Setenv("KRB5CCNAME", "")
	if _, err := CCachePath(""); err == nil {
		t.Fatal("no cache accepted")
	}
}

func TestPrepareStopsOnClockSkew(t *testing.T) {
	t.Setenv("KRB5_CONFIG", "")
	stubDC(t, "dc01.corp.example", true)
	dcClock = time.Now().Add(-2 * time.Hour)
	t.Cleanup(func() { dcClock = time.Time{} })
	cache := writeCCache(t, "audituser", "CORP.EXAMPLE", []string{"krbtgt", "CORP.EXAMPLE"}, time.Now().Add(8*time.Hour))
	_, err := Prepare(context.Background(), cache, "audituser", "corp.example", "198.51.100.10", t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "clock differs") || !strings.Contains(err.Error(), "ntpdate 198.51.100.10") {
		t.Fatalf("err = %v", err)
	}
	dcClock = time.Now().Add(-3 * time.Minute)
	if _, err := Prepare(context.Background(), cache, "audituser", "corp.example", "198.51.100.10", t.TempDir()); err != nil {
		t.Fatalf("a skew inside the limit was refused: %v", err)
	}
}

func TestParseGeneralizedTime(t *testing.T) {
	got, err := parseGeneralizedTime("20261201185810.0Z")
	if err != nil || !got.Equal(time.Date(2026, 12, 1, 18, 58, 10, 0, time.UTC)) {
		t.Fatalf("got %v, %v", got, err)
	}
}
