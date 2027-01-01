package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func serve(debug bool, target, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", target, strings.NewReader(body))
	r.Header.Set("X-Request-ID", "abc")
	w := httptest.NewRecorder()
	handler("hi", debug)(w, r)
	return w
}

func TestDebug(t *testing.T) {
	w := serve(true, "/a?status=503", strings.Repeat("x", 3000))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatal("status", w.Code)
	}
	body := w.Body.String()
	for _, want := range []string{"hi\n", "POST /a?status=503 HTTP/1.1", "X-Request-Id: abc", "body: 3000 bytes"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Count(body, "x") > bodyShown+10 {
		t.Error("body not truncated")
	}
}

func TestPlain(t *testing.T) {
	w := serve(false, "/a?status=503", "a=b")
	if w.Code != http.StatusOK || w.Body.String() != "POST 3 rid=true\n" {
		t.Fatalf("got %d %q", w.Code, w.Body.String())
	}
}

func TestTooLarge(t *testing.T) {
	for _, debug := range []bool{false, true} {
		if w := serve(debug, "/", strings.Repeat("x", maxBody+1)); w.Code != http.StatusRequestEntityTooLarge {
			t.Fatal(debug, w.Code)
		}
	}
}
