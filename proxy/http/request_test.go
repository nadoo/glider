package http

import (
	"bufio"
	"strings"
	"testing"
)

func TestParseRequestTarget(t *testing.T) {
	for _, tt := range []struct {
		name   string
		uri    string
		host   string
		target string
	}{
		{"absolute hostname", "http://example.com/path", "other.example", "example.com:80"},
		{"absolute hostname port", "http://example.com:8080/path", "other.example", "example.com:8080"},
		{"absolute IPv6", "http://[2001:db8::1]/path", "other.example", "[2001:db8::1]:80"},
		{"absolute IPv6 port", "http://[2001:db8::1]:8080/path", "other.example", "[2001:db8::1]:8080"},
		{"origin hostname", "/path", "example.com", "example.com:80"},
		{"origin hostname port", "/path", "example.com:8080", "example.com:8080"},
		{"origin IPv6", "/path", "[2001:db8::1]", "[2001:db8::1]:80"},
		{"origin IPv6 port", "/path", "[2001:db8::1]:8080", "[2001:db8::1]:8080"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			raw := "GET " + tt.uri + " HTTP/1.1\r\nHost: " + tt.host + "\r\n\r\n"
			req, err := parseRequest(bufio.NewReader(strings.NewReader(raw)))
			if err != nil {
				t.Fatal(err)
			}
			if req.target != tt.target {
				t.Errorf("target = %q, want %q", req.target, tt.target)
			}
			if req.ruri != "/path" {
				t.Errorf("relative URI = %q, want /path", req.ruri)
			}
		})
	}
}

func TestParseRequestMissingHost(t *testing.T) {
	for _, tt := range []struct {
		name string
		raw  string
		ruri string
	}{
		{"origin missing host", "GET /path HTTP/1.1\r\n\r\n", "/path"},
		{"origin empty host", "GET /path HTTP/1.1\r\nHost: \r\n\r\n", "/path"},
		{"origin port-only host", "GET /path HTTP/1.1\r\nHost: :8080\r\n\r\n", "/path"},
		{"absolute empty host", "GET http:///path HTTP/1.1\r\n\r\n", "/path"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req, err := parseRequest(bufio.NewReader(strings.NewReader(tt.raw)))
			if err != nil {
				t.Fatal(err)
			}
			if req.target != "" {
				t.Errorf("target = %q, want empty", req.target)
			}
			if req.ruri != tt.ruri {
				t.Errorf("relative URI = %q, want %q", req.ruri, tt.ruri)
			}
		})
	}
}

func TestParseConnectAuthority(t *testing.T) {
	for _, tt := range []struct {
		name      string
		authority string
		headers   string
	}{
		{"hostname", "example.com:443", "Host: other.example:8080\r\n"},
		{"IPv6", "[2001:db8::1]:8443", "Host: other.example:8080\r\n"},
		{"missing host", "example.com:443", ""},
		{"malformed host", "example.com:443", "Host: [invalid\r\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			raw := "CONNECT " + tt.authority + " HTTP/1.1\r\n" + tt.headers + "\r\n"
			req, err := parseRequest(bufio.NewReader(strings.NewReader(raw)))
			if err != nil {
				t.Fatal(err)
			}
			if req.uri != tt.authority || req.target != tt.authority {
				t.Errorf("CONNECT uri=%q target=%q, want %q", req.uri, req.target, tt.authority)
			}
		})
	}
}
