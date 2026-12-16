package main

import (
	"bufio"
	"strings"
	"testing"

	"github.com/howtomakeaname/univpn-cli/internal/config"
)

func TestReadSecretLine(t *testing.T) {
	r := bufio.NewReader(strings.NewReader(" p&+% \r\n123456\n"))
	b, err := readLine(r)
	if err != nil || string(b) != " p&+% " {
		t.Fatal("secret line modified", err)
	}
	b, err = readLine(r)
	if err != nil || string(b) != "123456" {
		t.Fatal("buffered second factor lost", err)
	}
	if _, err = readLine(bufio.NewReader(strings.NewReader(strings.Repeat("a", 129) + "\n"))); err == nil {
		t.Fatal("oversized secret accepted")
	}
}

func TestApplyKeepaliveFlags(t *testing.T) {
	base := config.Config{KeepaliveSeconds: 60, KeepaliveTarget: "10.44.0.2", KeepalivePort: 22}
	for _, tc := range []struct {
		name        string
		c           config.Config
		seconds     int
		target      string
		wantSeconds int
		wantTarget  string
		wantPort    int
		wantErr     bool
	}{
		{"no flags keep configuration", base, 0, "", 60, "10.44.0.2", 22, false},
		{"interval override", base, 30, "", 30, "10.44.0.2", 22, false},
		{"target override", base, 0, "10.44.0.9:443", 60, "10.44.0.9", 443, false},
		{"both overrides", config.Config{}, 120, "atlas.internal:80", 120, "atlas.internal", 80, false},
		{"target without interval", config.Config{}, 0, "10.44.0.9:443", 0, "", 0, true},
		{"short interval", base, 9, "", 0, "", 0, true},
		{"excessive interval", base, 86401, "", 0, "", 0, true},
		{"target without port", base, 0, "10.44.0.9", 0, "", 0, true},
		{"target with zero port", base, 0, "10.44.0.9:0", 0, "", 0, true},
		{"target with oversized port", base, 0, "10.44.0.9:65536", 0, "", 0, true},
		{"target with empty host", base, 0, ":22", 0, "", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := applyKeepaliveFlags(tc.c, tc.seconds, tc.target)
			if (err != nil) != tc.wantErr {
				t.Fatalf("expected err=%v, got %v", tc.wantErr, err)
			}
			if tc.wantErr {
				return
			}
			if c.KeepaliveSeconds != tc.wantSeconds || c.KeepaliveTarget != tc.wantTarget || c.KeepalivePort != tc.wantPort {
				t.Fatalf("got %+v", c)
			}
		})
	}
}
