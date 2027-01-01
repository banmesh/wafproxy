package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wafproxy/internal/config"
)

func setup(t *testing.T, mode string) (*Router, *[]map[string]any) {
	back := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_, _ = fmt.Fprintf(w, "%s|%d", r.Header.Get("X-Real-IP"), len(b))
	}))
	t.Cleanup(back.Close)
	p := filepath.Join(t.TempDir(), "config.json")
	cfg := fmt.Sprintf(`{"trusted_proxies":["10.0.0.0/8"],"apps":[{"host":"app.test","backend":%q,"mode":%q}]}`, back.URL, mode)
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	var events []map[string]any
	c, err := config.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	rt, err := New(c, func(e map[string]any) { events = append(events, e) }, false)
	if err != nil {
		t.Fatal(err)
	}
	return rt, &events
}

func do(rt *Router, method, target, body, peer, xff string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://app.test"+target, strings.NewReader(body))
	r.RemoteAddr = peer + ":1234"
	r.Header.Set("X-Forwarded-For", xff)
	r.Header.Set("User-Agent", "Mozilla/5.0")
	r.Header.Set("Accept", "*/*")
	if body != "" {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Content-Length", fmt.Sprint(len(body)))
	}
	w := httptest.NewRecorder()
	rt.ServeHTTP(w, r)
	return w
}

const sqli = "/?q=1%27%20OR%20%271%27=%271"

func TestModes(t *testing.T) {
	for mode, want := range map[string]int{"detect": 200, "block": 403} {
		rt, ev := setup(t, mode)
		if got := do(rt, "GET", sqli, "", "10.0.0.2", "203.0.113.7").Code; got != want {
			t.Fatal(mode, "query", got)
		}
		if got := do(rt, "POST", "/c", "x=%3Cscript%3Ealert(1)%3C/script%3E", "10.0.0.2", "203.0.113.7").Code; got != want {
			t.Fatal(mode, "body", got)
		}
		if len(*ev) != 2 || (*ev)[0]["uri"] != "/?q=" || (*ev)[0]["ip"] != "203.0.113.7" {
			t.Fatal(*ev)
		}
	}
}

func TestForwarding(t *testing.T) {
	rt, ev := setup(t, "block")
	big := "a=" + strings.Repeat("b", 300<<10)
	if got := do(rt, "POST", "/u", big, "10.0.0.2", "1.2.3.4, 203.0.113.7").Body.String(); got != fmt.Sprintf("203.0.113.7|%d", len(big)) {
		t.Fatal("body or client IP:", got)
	}
	if got := do(rt, "GET", "/", "", "198.51.100.9", "1.2.3.4").Body.String(); got != "198.51.100.9|0" {
		t.Fatal("spoofed header trusted:", got)
	}
	if len(*ev) != 0 {
		t.Fatal(*ev)
	}
	r := httptest.NewRequest("GET", "http://other.test/", nil)
	w := httptest.NewRecorder()
	rt.ServeHTTP(w, r)
	if w.Code != 404 {
		t.Fatal(w.Code)
	}
}

func TestLogAllowedRule(t *testing.T) {
	for _, tc := range []struct {
		logAllowed bool
		wantAction string
	}{{true, "allow"}, {false, "detect"}} {
		t.Run(fmt.Sprintf("log_allowed_%t", tc.logAllowed), func(t *testing.T) {
			back := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, "backend")
			}))
			t.Cleanup(back.Close)
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "app.conf"), []byte(`SecRule REQUEST_URI "@streq /allow" "id:1234,phase:1,allow,nolog"`), 0o600); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "config.json")
			cfg := fmt.Sprintf(`{"apps":[{"host":"app.test","backend":%q,"mode":"block","rules":"app.conf","log_allowed":%t}]}`, back.URL, tc.logAllowed)
			if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
				t.Fatal(err)
			}
			c, err := config.Load(path)
			if err != nil {
				t.Fatal(err)
			}
			var events []map[string]any
			rt, err := New(c, func(e map[string]any) { events = append(events, e) }, false)
			if err != nil {
				t.Fatal(err)
			}
			if got := do(rt, "GET", "/allow", "", "10.0.0.2", "").Code; got != http.StatusOK {
				t.Fatalf("allow rule response = %d, want %d", got, http.StatusOK)
			}
			if len(events) != 1 || events[0]["action"] != tc.wantAction || events[0]["rule_ids"] != ",1234," {
				t.Fatalf("events = %#v, want one %s event for rule 1234", events, tc.wantAction)
			}
		})
	}
}

func TestAuditLogRuleEmitsEvent(t *testing.T) {
	back := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "backend")
	}))
	t.Cleanup(back.Close)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "app.conf"), []byte(`SecRule REMOTE_ADDR "^10\.0\.0\.2$" "auditlog,phase:1,id:100,allow"`), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.json")
	cfg := fmt.Sprintf(`{"apps":[{"host":"app.test","backend":%q,"mode":"block","rules":"app.conf"}]}`, back.URL)
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	var events []map[string]any
	rt, err := New(c, func(e map[string]any) { events = append(events, e) }, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := do(rt, "GET", "/", "", "10.0.0.2", "").Code; got != http.StatusOK {
		t.Fatalf("auditlog rule response = %d, want %d", got, http.StatusOK)
	}
	if len(events) != 1 || events[0]["action"] != "detect" || events[0]["rule_ids"] != ",100," {
		t.Fatalf("events = %#v, want one event for auditlog rule 100", events)
	}
}

func TestLogConfiguredExclusions(t *testing.T) {
	for _, logExclusions := range []bool{false, true} {
		t.Run(fmt.Sprintf("log_exclusions_%t", logExclusions), func(t *testing.T) {
			back := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, "backend")
			}))
			t.Cleanup(back.Close)
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "app.conf"), []byte("SecRuleRemoveById 930120 911100\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "config.json")
			cfg := fmt.Sprintf(`{"apps":[{"host":"app.test","backend":%q,"mode":"block","rules":"app.conf","log_exclusions":%t}]}`, back.URL, logExclusions)
			if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
				t.Fatal(err)
			}
			c, err := config.Load(path)
			if err != nil {
				t.Fatal(err)
			}
			var events []map[string]any
			rt, err := New(c, func(e map[string]any) { events = append(events, e) }, false)
			if err != nil {
				t.Fatal(err)
			}
			if got := do(rt, "GET", "/clean", "", "10.0.0.2", "").Code; got != http.StatusOK {
				t.Fatalf("clean request response = %d, want %d", got, http.StatusOK)
			}
			if !logExclusions {
				if len(events) != 0 {
					t.Fatalf("events = %#v, want no event by default", events)
				}
				return
			}
			if len(events) != 1 || events[0]["action"] != "pass" || events[0]["excluded_rule_ids"] != ",930120,911100," || events[0]["rule_ids"] != ",," {
				t.Fatalf("events = %#v, want pass event with configured exclusions but no matched rule IDs", events)
			}
		})
	}
}

func TestProxyStreams(t *testing.T) {
	// Backend writes a chunk, flushes, then waits for a signal to write more.
	ready := make(chan struct{})
	back := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f := w.(http.Flusher)
		_, _ = io.WriteString(w, "first\n")
		f.Flush()
		close(ready)
		<-r.Context().Done() // hold open until client disconnects
	}))
	t.Cleanup(back.Close)

	p := filepath.Join(t.TempDir(), "config.json")
	cfg := fmt.Sprintf(`{"apps":[{"host":"app.test","backend":%q,"mode":"detect"}]}`, back.URL)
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

	front := httptest.NewServer(rt)
	t.Cleanup(front.Close)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", front.URL+"/", nil)
	req.Host = "app.test"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	// Read the first chunk before the backend would otherwise finish.
	buf := make([]byte, 6)
	done := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(resp.Body, buf)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("read first chunk: %v", err)
		}
		if string(buf) != "first\n" {
			t.Fatalf("got %q", buf)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("response was not flushed; statusRecorder is breaking streaming")
	}
}

func TestPluginLoad(t *testing.T) {
	dir := t.TempDir()
	pdir := filepath.Join(dir, "plugins", "demo")
	if err := os.MkdirAll(pdir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pdir, "demo-before.conf"),
		[]byte(`SecRule REQUEST_URI "@contains /plugin-test" "id:9999,phase:1,deny,status:403"`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "config.json")
	body := `{"apps":[{"host":"app.test","backend":"http://app:3000","mode":"block","plugins":["plugins/demo/*.conf"]}]}`
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(cfg)
	if err != nil {
		t.Fatal(err)
	}
	rt, err := New(c, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := do(rt, "GET", "/plugin-test", "", "10.0.0.2", "").Code; got != http.StatusForbidden {
		t.Fatalf("plugin rule did not fire: %d", got)
	}
}
