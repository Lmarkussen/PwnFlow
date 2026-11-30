package kerberos

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// FromCertificate obtains a TGT for the certificate's account through PKINIT
// with Certipy (`certipy auth -no-hash`) and returns the ticket cache it wrote.
// The NT hash is deliberately not requested: the certificate is used to log
// in, not to recover the account's hash. Each exchange writes into a fresh
// directory under stateDir, so an earlier cache is never picked up.
func FromCertificate(ctx context.Context, certipy, pfx, pfxPassword, username, domain, dcAddress, stateDir string) (string, error) {
	pfx, err := filepath.Abs(pfx)
	if err != nil {
		return "", err
	}
	if info, err := os.Stat(pfx); err != nil || !info.Mode().IsRegular() {
		return "", fmt.Errorf("certificate %s is not a readable file", pfx)
	}
	directory := filepath.Join(stateDir, "pkinit-"+time.Now().UTC().Format("20060102-150405.000000000"))
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return "", err
	}
	user := username
	if index := strings.IndexAny(user, `@\`); index >= 0 {
		if user[index] == '@' {
			user = user[:index]
		} else {
			user = user[index+1:]
		}
	}
	args := []string{"auth", "-pfx", pfx, "-dc-ip", dcAddress, "-username", user, "-domain", domain, "-no-hash"}
	if pfxPassword != "" {
		args = append(args, "-password", pfxPassword)
	}
	runCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	command := exec.CommandContext(runCtx, certipy, args...)
	command.Dir = directory
	var output bytes.Buffer
	command.Stdout, command.Stderr = &output, &output
	runErr := command.Run()
	text := output.String()
	if pfxPassword != "" {
		text = strings.ReplaceAll(text, pfxPassword, "[REDACTED]")
	}
	caches, _ := filepath.Glob(filepath.Join(directory, "*.ccache"))
	if runErr != nil || len(caches) != 1 || strings.Contains(text, "[-] Got error") {
		reason := lastLine(text)
		if runErr != nil && reason == "" {
			reason = runErr.Error()
		}
		return "", fmt.Errorf("PKINIT with the certificate failed: %s", fallback(reason, "Certipy wrote no ticket cache"))
	}
	return caches[0], nil
}

// lastLine picks Certipy's error line ("[-] Got error ..."), else the last
// line that is not one of its generic hints.
func lastLine(text string) string {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	for _, line := range lines {
		if line = strings.TrimSpace(line); strings.HasPrefix(line, "[-] Got error") {
			return line
		}
	}
	for index := len(lines) - 1; index >= 0; index-- {
		line := strings.TrimSpace(lines[index])
		if line != "" && !strings.Contains(line, "-debug") && !strings.Contains(line, "See the wiki") {
			return line
		}
	}
	return ""
}

func fallback(value, other string) string {
	if value == "" {
		return other
	}
	return value
}
