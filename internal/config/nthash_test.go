package config

import "testing"

func TestParseNTHash(t *testing.T) {
	for input, want := range map[string]string{
		"31d6cfe0d16ae931b73c59d7e0c089c0": "31d6cfe0d16ae931b73c59d7e0c089c0", ":31D6CFE0D16AE931B73C59D7E0C089C0": "31d6cfe0d16ae931b73c59d7e0c089c0",
		"aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0": "31d6cfe0d16ae931b73c59d7e0c089c0",
	} {
		if got, err := ParseNTHash(input); err != nil || got != want {
			t.Fatalf("ParseNTHash(%q) = %q, %v", input, got, err)
		}
	}
	for _, bad := range []string{"", "nothex", "31d6cfe0d16ae931b73c59d7e0c089c0"[:31], "zz:31d6cfe0d16ae931b73c59d7e0c089c0", "31d6cfe0d16ae931b73c59d7e0c089c0" + "0"} {
		if _, err := ParseNTHash(bad); err == nil {
			t.Fatalf("ParseNTHash(%q) accepted", bad)
		}
	}
	if (Config{NTHash: "31d6cfe0d16ae931b73c59d7e0c089c0"}).Secret() != "31d6cfe0d16ae931b73c59d7e0c089c0" || (Config{Password: "p", NTHash: "31d6cfe0d16ae931b73c59d7e0c089c0"}).Secret() != "p" {
		t.Fatal("Secret does not prefer the password")
	}
}
