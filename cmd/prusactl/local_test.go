package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/trevin-lee/prusactl/internal/local"
)

func TestVerificationLink(t *testing.T) {
	cases := []struct {
		name    string
		origin  string
		pair    local.Pairing
		want    string
		wantErr string
	}{
		{"http behind https proxy", "https://prusa.example", local.Pairing{VerificationURIComplete: "http://prusa.example/pair?code=A"}, "https://prusa.example/pair?code=A", ""},
		{"case, port, query, fragment", "https://prusa.example:8443", local.Pairing{VerificationURIComplete: "HTTP://PRUSA.EXAMPLE:8080/sub/pair?code=A%2DB#top"}, "https://prusa.example:8443/sub/pair?code=A%2DB#top", ""},
		{"keeps trusted port when omitted", "https://prusa.example:8443", local.Pairing{VerificationURIComplete: "http://prusa.example/pair"}, "https://prusa.example:8443/pair", ""},
		{"ipv6 origin", "https://[::1]:8443", local.Pairing{VerificationURIComplete: "http://[::1]:8080/pair"}, "https://[::1]:8443/pair", ""},
		{"keeps https on http origin", "http://prusa.example:8080", local.Pairing{VerificationURIComplete: "https://PRUSA.EXAMPLE:8080/pair"}, "https://prusa.example:8080/pair", ""},
		{"root-relative path", "https://prusa.example", local.Pairing{VerificationURIComplete: "/pair?code=A"}, "https://prusa.example/pair?code=A", ""},
		{"relative path", "https://prusa.example:8443", local.Pairing{VerificationURIComplete: "pair?code=A"}, "https://prusa.example:8443/pair?code=A", ""},
		{"fallback verification_uri", "https://prusa.example", local.Pairing{VerificationURIComplete: "  ", VerificationURI: "/pair"}, "https://prusa.example/pair", ""},
		{"foreign host", "https://prusa.example", local.Pairing{VerificationURIComplete: "https://evil.example/pair"}, "", "evil.example"},
		{"subdomain host", "https://prusa.example", local.Pairing{VerificationURIComplete: "https://sub.prusa.example/pair"}, "", "unexpected host"},
		{"suffix host", "https://prusa.example", local.Pairing{VerificationURIComplete: "https://prusa.example.evil.example/pair"}, "", "unexpected host"},
		{"https upgrade port mismatch", "http://prusa.example:8080", local.Pairing{VerificationURIComplete: "https://prusa.example:9443/pair"}, "", "unexpected host"},
		{"scheme-relative foreign", "https://prusa.example", local.Pairing{VerificationURIComplete: "//evil.example/pair"}, "", "without a scheme"},
		{"scheme-relative same host", "https://prusa.example", local.Pairing{VerificationURIComplete: "//prusa.example/pair"}, "", "without a scheme"},
		{"triple slash path", "https://prusa.example", local.Pairing{VerificationURIComplete: "///evil.example/pair"}, "", "invalid"},
		{"userinfo spoofing", "https://prusa.example", local.Pairing{VerificationURIComplete: "https://prusa.example@evil.example/pair"}, "", "invalid"},
		{"backslash confusion", "https://prusa.example", local.Pairing{VerificationURIComplete: `https://prusa.example\@evil.example/pair`}, "", "invalid"},
		{"javascript opaque url", "https://prusa.example", local.Pairing{VerificationURIComplete: "javascript:alert(1)"}, "", "invalid"},
		{"file scheme", "https://prusa.example", local.Pairing{VerificationURIComplete: "file:///etc/passwd"}, "", "unsupported scheme"},
		{"empty links", "https://prusa.example", local.Pairing{}, "", "without a verification link"},
		{"bad complete does not fall back", "https://prusa.example", local.Pairing{VerificationURIComplete: "https://evil.example/pair", VerificationURI: "/pair"}, "", "evil.example"},
		{"invalid origin", "ftp://prusa.example", local.Pairing{VerificationURIComplete: "/pair"}, "", "invalid server origin"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := verificationLink(tc.origin, &tc.pair)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("got (%q, %v), want error containing %q", got, err, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("got (%q, %v), want (%q, nil)", got, err, tc.want)
			}
		})
	}
}

func TestSaveTokenErr(t *testing.T) {
	sentinel := errors.New("backend failed")
	cases := []struct {
		name    string
		backend string
		label   string
		want    []string
		forbid  []string
	}{
		{
			name:   "keychain failure",
			label:  "my-app",
			want:   []string{"backend failed", "Revoke", `"my-app"`, "https://prusa.example", "api credentials", "PRUSACTL_KEYRING=file", "plaintext", "0600"},
			forbid: []string{"left unchanged"},
		},
		{
			name:    "file backend already set",
			backend: "file",
			want:    []string{"backend failed", "Revoke", "the credential", "https://prusa.example", "api credentials", "file error"},
			forbid:  []string{"left unchanged", "PRUSACTL_KEYRING=file"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PRUSACTL_KEYRING", tc.backend)
			err := saveTokenErr("https://prusa.example", tc.label, sentinel)
			if !errors.Is(err, sentinel) {
				t.Fatalf("error does not wrap sentinel: %v", err)
			}
			msg := err.Error()
			for _, s := range tc.want {
				if !strings.Contains(msg, s) {
					t.Errorf("error missing %q: %s", s, msg)
				}
			}
			for _, s := range tc.forbid {
				if strings.Contains(msg, s) {
					t.Errorf("error should not contain %q: %s", s, msg)
				}
			}
		})
	}
}
