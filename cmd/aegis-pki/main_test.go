package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aegis/internal/jwtx"
	"aegis/internal/pki"
)

func TestPKICommands(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{
		{"init-ca", "-dir", dir},
		{"issue", "server", "-dir", dir, "-sans", "localhost, 127.0.0.1 ,"},
		{"issue", "client", "-dir", dir, "-name", "robot", "-out", "robot"},
		{"assertion-key", "-dir", dir},
		{"revoke", "-dir", dir, "-cert", filepath.Join(dir, "robot.crt")},
	} {
		if err := run(args); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	server, err := os.ReadFile(filepath.Join(dir, "server.crt"))
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := pki.ParseCertificate(server)
	if err != nil || len(leaf.DNSNames) != 1 || len(leaf.IPAddresses) != 1 {
		t.Fatalf("server SANs not parsed: %v", err)
	}
	pub, err := os.ReadFile(filepath.Join(dir, "assertion.pub"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = jwtx.PublicJWKFromPEM(pub); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(filepath.Join(dir, "assertion.key")); err != nil || info.Mode().Perm()&0077 != 0 {
		t.Fatal("assertion key missing or readable by others")
	}
	robot, _ := os.ReadFile(filepath.Join(dir, "robot.crt"))
	revoked, _ := os.ReadFile(filepath.Join(dir, "revoked.txt"))
	cert, _ := pki.ParseCertificate(robot)
	if strings.TrimSpace(string(revoked)) != pki.SerialHex(cert) {
		t.Fatal("revocation not recorded")
	}
	for _, args := range [][]string{
		{"assertion-key", "-dir", dir},
		{"assertion-key", "-dir", dir, "-out", "../escape"},
		{"issue", "server", "-dir", dir, "-sans", " , "},
		{"unknown"},
		{},
	} {
		if run(args) == nil {
			t.Fatalf("%v unexpectedly succeeded", args)
		}
	}
}
