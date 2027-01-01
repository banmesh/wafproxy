package proxy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"wafproxy/internal/config"
)

func check(rt *Router, peer, method, uri, body string) int {
	r := httptest.NewRequest("GET", "http://wafproxy:8082/", strings.NewReader(body))
	r.RemoteAddr = peer + ":1234"
	for k, v := range map[string]string{
		"X-Forwarded-For": "203.0.113.7", "X-Forwarded-Method": method,
		"X-Forwarded-Host": "app.test", "X-Forwarded-Uri": uri,
		"User-Agent": "Mozilla/5.0", "Accept": "*/*",
	} {
		r.Header.Set(k, v)
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	w := httptest.NewRecorder()
	rt.Check(w, r)
	return w.Code
}

func TestCheck(t *testing.T) {
	rt, ev := setup(t, "block")
	if got := check(rt, "10.0.0.2", "GET", "/", ""); got != http.StatusOK {
		t.Fatal("clean", got)
	}
	if got := check(rt, "10.0.0.2", "GET", sqli, ""); got != http.StatusForbidden {
		t.Fatal("query", got)
	}
	if got := check(rt, "10.0.0.2", "POST", "/c", "x=%3Cscript%3Ealert(1)%3C/script%3E"); got != http.StatusForbidden {
		t.Fatal("body", got)
	}
	if len(*ev) != 2 || (*ev)[0]["ip"] != "203.0.113.7" || (*ev)[1]["method"] != "POST" || (*ev)[1]["uri"] != "/c" {
		t.Fatal(*ev)
	}
	if got := check(rt, "198.51.100.1", "GET", "/", ""); got != http.StatusForbidden || len(*ev) != 2 {
		t.Fatal("untrusted peer", got)
	}
	if got := check(rt, "10.0.0.2", "", "/", ""); got != http.StatusBadRequest {
		t.Fatal("missing method", got)
	}
}

func TestCheckDetect(t *testing.T) {
	rt, ev := setup(t, "detect")
	if got := check(rt, "10.0.0.2", "GET", sqli, ""); got != http.StatusOK {
		t.Fatal(got)
	}
	if len(*ev) != 1 || (*ev)[0]["status"] != 0 || (*ev)[0]["action"] != "detect" {
		t.Fatal(*ev)
	}
}

func TestCheckRules(t *testing.T) {
	back := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(back.Close)
	dir := t.TempDir()
	for name, body := range map[string]string{
		"app.conf":         "SecRuleRemoveById 911100\n",
		"forwardauth.conf": "SecRuleRemoveById 942100\n",
		"config.json": fmt.Sprintf(`{"trusted_proxies":["10.0.0.0/8"],"apps":[{"host":"app.test","backend":%q,`+
			`"mode":"block","rules":"app.conf","check_rules":"forwardauth.conf","log_exclusions":true}]}`, back.URL),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c, err := config.Load(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	var events []map[string]any
	rt, err := New(c, func(e map[string]any) { events = append(events, e) }, false)
	if err != nil {
		t.Fatal(err)
	}
	// The exception applies to the check listener only.
	if got := check(rt, "10.0.0.2", "GET", sqli, ""); got != http.StatusOK {
		t.Fatal("check", got)
	}
	if got := events[len(events)-1]["excluded_rule_ids"]; got != ",911100,942100," {
		t.Fatal("excluded", got)
	}
	if got := do(rt, "GET", sqli, "", "10.0.0.2", "203.0.113.7").Code; got != http.StatusForbidden {
		t.Fatal("proxy", got)
	}
}

func TestWildcardForwardAuth(t *testing.T) {
	back := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(back.Close)
	p := filepath.Join(t.TempDir(), "config.json")
	cfg := fmt.Sprintf(`{"trusted_proxies":["10.0.0.0/8"],"apps":[`+
		`{"host":"*","forward_auth":true,"mode":"block"},`+
		`{"host":"app.test","backend":%q,"mode":"detect"}]}`, back.URL)
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	rt, err := New(c, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	other := func(uri string) int {
		r := httptest.NewRequest("GET", "http://wafproxy:8082/", nil)
		r.RemoteAddr = "10.0.0.2:1"
		r.Header.Set("X-Forwarded-Method", "GET")
		r.Header.Set("X-Forwarded-Host", "other.test")
		r.Header.Set("X-Forwarded-Uri", uri)
		w := httptest.NewRecorder()
		rt.Check(w, r)
		return w.Code
	}
	if got := other(sqli); got != http.StatusForbidden {
		t.Fatal("wildcard", got)
	}
	// The exact entry (detect) wins over "*" (block).
	if got := check(rt, "10.0.0.2", "GET", sqli, ""); got != http.StatusOK {
		t.Fatal("exact", got)
	}
	// "*" is forward_auth only, so the proxy listener has no route.
	r := httptest.NewRequest("GET", "http://other.test/", nil)
	w := httptest.NewRecorder()
	rt.ServeHTTP(w, r)
	if w.Code != http.StatusNotFound {
		t.Fatal("proxy", w.Code)
	}
}
