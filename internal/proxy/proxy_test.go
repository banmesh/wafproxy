package proxy

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
