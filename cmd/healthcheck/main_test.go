package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestProbeURL(t *testing.T) {
	cases := []struct {
		addr    string
		want    string
		wantErr bool
	}{
		{addr: ":8080", want: "http://127.0.0.1:8080/healthz"},
		{addr: "0.0.0.0:8081", want: "http://127.0.0.1:8081/healthz"},
		{addr: "[::]:8082", want: "http://127.0.0.1:8082/healthz"},
		{addr: "10.1.2.3:8083", want: "http://10.1.2.3:8083/healthz"},
		{addr: "[fdaa::3]:8084", want: "http://[fdaa::3]:8084/healthz"},
		{addr: "", wantErr: true},
		{addr: "8080", wantErr: true},
		{addr: "host:", wantErr: true},
	}
	for _, c := range cases {
		got, err := probeURL(c.addr)
		if c.wantErr {
			if err == nil {
				t.Errorf("probeURL(%q) = %q, want an error", c.addr, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("probeURL(%q): %v", c.addr, err)
			continue
		}
		if got != c.want {
			t.Errorf("probeURL(%q) = %q, want %q", c.addr, got, c.want)
		}
	}
}

func listenAddr(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return ":" + port
}

func TestProbe(t *testing.T) {
	var gotPath string
	healthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
	}))
	defer healthy.Close()
	if err := probe(listenAddr(t, healthy), healthy.Client()); err != nil {
		t.Fatalf("healthy service: %v", err)
	}
	if gotPath != "/healthz" {
		t.Fatalf("probed %q, want /healthz", gotPath)
	}

	unhealthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer unhealthy.Close()
	if err := probe(listenAddr(t, unhealthy), unhealthy.Client()); err == nil {
		t.Fatal("503 from /healthz: want an error")
	}

	down := httptest.NewServer(http.NotFoundHandler())
	addr := listenAddr(t, down)
	down.Close()
	if err := probe(addr, &http.Client{}); err == nil {
		t.Fatal("nothing listening: want an error")
	}
}
