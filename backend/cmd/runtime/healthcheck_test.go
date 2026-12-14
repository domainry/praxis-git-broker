package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRunHealthcheck(t *testing.T) {
	okServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ready":
			w.WriteHeader(http.StatusOK)
		case "/nocontent":
			w.WriteHeader(http.StatusNoContent)
		case "/redirect":
			http.Redirect(w, r, "http://127.0.0.1/ready", http.StatusFound)
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer okServer.Close()

	if err := runHealthcheck(okServer.URL + "/ready"); err != nil {
		t.Fatalf("expected 200 to succeed, got %v", err)
	}
	if err := runHealthcheck(okServer.URL + "/nocontent"); err != nil {
		t.Fatalf("expected 204 to succeed, got %v", err)
	}
	if err := runHealthcheck(okServer.URL + "/unavailable"); err == nil {
		t.Fatalf("expected 503 to fail")
	}
	if err := runHealthcheck(okServer.URL + "/redirect"); err == nil {
		t.Fatalf("expected redirect to fail")
	}
	for _, rejected := range []string{
		"https://127.0.0.1:31950/ready",
		"http://169.254.169.254/latest/meta-data/",
		"http://example.com/ready",
		"http://127.0.0.1@example.com/ready",
		"file:///etc/passwd",
		"://bad-url",
	} {
		if err := runHealthcheck(rejected); err == nil {
			t.Fatalf("expected %q to be rejected", rejected)
		}
	}
}
