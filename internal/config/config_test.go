package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	data := `{"trusted_proxies":["10.0.0.0/8"],"apps":[{"host":"APP.TEST","backend":"http://app:3000","mode":"block","rules":"app.conf"}]}`
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Apps[0].Host; got != "app.test" {
		t.Fatalf("host = %q", got)
	}
	if got, want := c.Apps[0].Rules, filepath.Join(dir, "app.conf"); got != want {
		t.Fatalf("rules path = %q, want %q", got, want)
	}
	if got := c.TrustedProxies[0].String(); got != "10.0.0.0/8" {
		t.Fatalf("trusted proxy = %q", got)
	}
}

func TestLoadAbsoluteRulePath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	data := `{"apps":[{"host":"app.test","backend":"http://app:3000","mode":"detect","rules":"/etc/waf/extra.conf","check_rules":"/etc/waf/check.conf"}]}`
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Apps[0].Rules; got != "/etc/waf/extra.conf" {
		t.Fatalf("rules = %q", got)
	}
	if got := c.Apps[0].CheckRules; got != "/etc/waf/check.conf" {
		t.Fatalf("check_rules = %q", got)
	}
}

func TestLoadRejectsUnknownFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	data := `{"apps":[{"host":"app.test","backend":"http://app:3000","mode":"detect","unexpected":true}]}`
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("Load error = %v, want unknown-field error", err)
	}
}
