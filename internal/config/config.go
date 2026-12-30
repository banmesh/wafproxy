package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

type Config struct {
	TrustedProxies []netip.Prefix `json:"trusted_proxies"`
	Apps           []App          `json:"apps"`
}

type App struct {
	Host          string `json:"host"`
	Backend       string `json:"backend"`
	Mode          string `json:"mode"`
	Rules         string `json:"rules"`
	LogAllowed    bool   `json:"log_allowed"`
	LogExclusions bool   `json:"log_exclusions"`
}

func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if len(c.Apps) == 0 {
		return nil, fmt.Errorf("config: no apps")
	}
	seen := make(map[string]bool, len(c.Apps))
	for i := range c.Apps {
		a := &c.Apps[i]
		host := strings.ToLower(a.Host)
		u, err := url.Parse(a.Backend)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return nil, fmt.Errorf("%s: bad backend %q", host, a.Backend)
		}
		if host == "" || seen[host] {
			return nil, fmt.Errorf("empty or duplicate host %q", host)
		}
		seen[host] = true
		if a.Mode != "detect" && a.Mode != "block" {
			return nil, fmt.Errorf("%s: mode must be detect or block", host)
		}
		a.Host = host
		if a.Rules != "" {
			a.Rules = filepath.Join(filepath.Dir(path), a.Rules)
		}
	}
	return &c, nil
}
