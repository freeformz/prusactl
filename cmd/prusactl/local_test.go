package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zalando/go-keyring"

	"github.com/trevin-lee/prusactl/internal/appdir"
	"github.com/trevin-lee/prusactl/internal/appdir/appdirtest"
	"github.com/trevin-lee/prusactl/internal/local"
	"github.com/trevin-lee/prusactl/internal/secret"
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
		{"keeps https default 80 to 443", "http://prusa.example", local.Pairing{VerificationURIComplete: "https://PRUSA.EXAMPLE:443/pair?code=A"}, "https://prusa.example/pair?code=A", ""},
		{"keeps https explicit 80 to 443", "http://prusa.example:80", local.Pairing{VerificationURIComplete: "https://prusa.example/pair"}, "https://prusa.example/pair", ""},
		{"keeps https ipv6 80 to 443", "http://[::1]:80", local.Pairing{VerificationURIComplete: "https://[::1]:443/pair"}, "https://[::1]/pair", ""},
		{"keeps https explicit 80 to 80", "http://prusa.example:80", local.Pairing{VerificationURIComplete: "https://prusa.example:80/pair"}, "https://prusa.example:80/pair", ""},
		{"https origin does not downgrade :80", "https://prusa.example", local.Pairing{VerificationURIComplete: "http://prusa.example:80/pair"}, "https://prusa.example/pair", ""},
		{"root-relative path", "https://prusa.example", local.Pairing{VerificationURIComplete: "/pair?code=A"}, "https://prusa.example/pair?code=A", ""},
		{"relative path", "https://prusa.example:8443", local.Pairing{VerificationURIComplete: "pair?code=A"}, "https://prusa.example:8443/pair?code=A", ""},
		{"fallback verification_uri", "https://prusa.example", local.Pairing{VerificationURIComplete: "  ", VerificationURI: "/pair"}, "https://prusa.example/pair", ""},
		{"foreign host", "https://prusa.example", local.Pairing{VerificationURIComplete: "https://evil.example/pair"}, "", "evil.example"},
		{"subdomain host", "https://prusa.example", local.Pairing{VerificationURIComplete: "https://sub.prusa.example/pair"}, "", "unexpected host"},
		{"suffix host", "https://prusa.example", local.Pairing{VerificationURIComplete: "https://prusa.example.evil.example/pair"}, "", "unexpected host"},
		{"https upgrade port mismatch", "http://prusa.example:8080", local.Pairing{VerificationURIComplete: "https://prusa.example:9443/pair"}, "", "unexpected host"},
		{"https upgrade 8080 to 443", "http://prusa.example:8080", local.Pairing{VerificationURIComplete: "https://prusa.example/pair"}, "", "unexpected host"},
		{"https upgrade 80 to 9443", "http://prusa.example:80", local.Pairing{VerificationURIComplete: "https://prusa.example:9443/pair"}, "", "unexpected host"},
		{"scheme-relative foreign", "https://prusa.example", local.Pairing{VerificationURIComplete: "//evil.example/pair"}, "", "without a scheme"},
		{"scheme-relative same host", "https://prusa.example", local.Pairing{VerificationURIComplete: "//prusa.example/pair"}, "", "without a scheme"},
		{"triple slash path", "https://prusa.example", local.Pairing{VerificationURIComplete: "///evil.example/pair"}, "", "invalid"},
		{"fragment-only link", "https://prusa.example", local.Pairing{VerificationURIComplete: "#section"}, "", "invalid"},
		{"bare fragment", "https://prusa.example", local.Pairing{VerificationURIComplete: "#"}, "", "invalid"},
		{"empty query fragment", "https://prusa.example", local.Pairing{VerificationURIComplete: "?#section"}, "", "invalid"},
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

func assertErr(t *testing.T, err, wantErr error, want, forbid []string) {
	t.Helper()
	if err == nil {
		t.Fatal("expected error")
	}
	if wantErr != nil && !errors.Is(err, wantErr) {
		t.Fatalf("error %v does not wrap %v", err, wantErr)
	}
	msg := err.Error()
	for _, s := range want {
		if !strings.Contains(msg, s) {
			t.Errorf("error missing %q: %s", s, msg)
		}
	}
	for _, s := range forbid {
		if strings.Contains(msg, s) {
			t.Errorf("error should not contain %q: %s", s, msg)
		}
	}
}

func TestSaveTokenErr(t *testing.T) {
	sentinel := errors.New("backend failed")
	const tok = "tok-must-never-appear"
	cases := []struct {
		name, fallback string
		cred           *local.Credential
		err            error
		want, forbid   []string
	}{
		{"keyring failure", "", &local.Credential{ID: "cred-1", Name: "my-app", Token: tok}, fmt.Errorf("%w: %w", secret.ErrKeyring, sentinel),
			[]string{"saving the token", "backend failed", `"my-app"`, `(ID "cred-1")`, "https://prusa.example", "PRUSACTL_KEYRING=file", "0600"},
			[]string{"saving the config", "keychain", tok}},
		{"cleanup failure after store", "", &local.Credential{ID: "cred-2", Name: "my-app", Token: tok}, fmt.Errorf("%w: %w", secret.ErrFileCleanup, sentinel),
			[]string{"token was stored", "cleanup failed", "local config was not updated", "Revoke", `"my-app"`, `(ID "cred-2")`, "https://prusa.example"},
			[]string{"or revoke", "PRUSACTL_KEYRING=file", "keychain", tok}},
		{"unclassified with fallback", "cli-app", &local.Credential{Token: tok}, sentinel,
			[]string{"saving the token", `"cli-app"`, "credential storage error"},
			[]string{"ID ", "PRUSACTL_KEYRING=file", "keychain", tok}},
		{"id only", "", &local.Credential{ID: "cred-only", Token: tok}, sentinel,
			[]string{`the credential (ID "cred-only")`}, []string{"PRUSACTL_KEYRING=file", tok}},
		{"neither name nor id", "", &local.Credential{Token: tok}, sentinel,
			[]string{"Revoke the credential under api credentials"}, []string{"ID ", tok}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertErr(t, saveTokenErr("https://prusa.example", tc.cred, tc.fallback, tc.err), sentinel, tc.want, tc.forbid)
		})
	}
}

func TestSaveConfigErr(t *testing.T) {
	sentinel := errors.New("write failed")
	const origin, tok = "https://prusa.example", "tok-must-never-appear"
	cred := &local.Credential{ID: "cred-7", Name: "my-app", Token: tok}
	appdirtest.Use(t)
	t.Setenv("PRUSACTL_KEYRING", "file")

	err := saveConfigErr(origin, cred, "cli-app", sentinel)
	assertErr(t, err, sentinel,
		[]string{"saving the config", "write failed", "Revoke", `"my-app"`, `(ID "cred-7")`, origin, "local-token:" + origin, "if unused", "secrets.json", "fix the config error", "pair again"},
		[]string{tok})
}

func pairTestServer(t *testing.T, cred local.Credential) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/auth/app-pairings":
			_ = json.NewEncoder(w).Encode(local.Pairing{
				DeviceCode: "dev-1", UserCode: "ABCD-1234",
				VerificationURIComplete: srv.URL + "/pair?code=ABCD-1234", ExpiresIn: 60, Interval: 1,
			})
		case "/api/v1/auth/app-pairings/token":
			_ = json.NewEncoder(w).Encode(cred)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func pairNoOpenOptions(t *testing.T) options {
	t.Helper()
	fs := flag.NewFlagSet("local", flag.ContinueOnError)
	fs.Bool("no-open", true, "")
	return options{fs: fs}
}

func TestLocalPairSaveFailures(t *testing.T) {
	const newToken = "new-secret-token-never-print"
	cred := local.Credential{ID: "cred-9", Name: "test-app", Subject: "user:test", Scopes: []string{local.ScopeRead}, Token: newToken}

	t.Run("keyring refusal preserves preexisting token", func(t *testing.T) {
		home := appdirtest.Use(t)
		srv := pairTestServer(t, cred)
		t.Setenv("PRUSACTL_LOCAL_CONFIG", filepath.Join(home, "local.json"))
		t.Setenv("PRUSACTL_LOCAL_TOKEN", "")
		t.Setenv("PRUSACTL_KEYRING", "file")
		if err := (local.Config{URL: srv.URL}).SaveToken("preexisting-token"); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PRUSACTL_KEYRING", "")
		keyring.MockInitWithError(errors.New("User canceled the operation."))
		t.Cleanup(keyring.MockInit)

		err := localCommand(context.Background(), pairNoOpenOptions(t), []string{"pair", srv.URL})
		assertErr(t, err, secret.ErrKeyring,
			[]string{"saving the token", `"test-app"`, `(ID "cred-9")`, srv.URL, "PRUSACTL_KEYRING=file", "0600"},
			[]string{"saving the config", "keychain", newToken})
		t.Setenv("PRUSACTL_KEYRING", "file")
		if got, terr := (local.Config{URL: srv.URL}).Token(); terr != nil || got != "preexisting-token" {
			t.Fatalf("token = (%q, %v), want preexisting-token", got, terr)
		}
	})

	t.Run("cleanup failure reports stored token without rollback", func(t *testing.T) {
		home := appdirtest.Use(t)
		dir, err := appdir.Dir()
		if err != nil {
			t.Fatal(err)
		}
		srv := pairTestServer(t, cred)
		cfgPath := filepath.Join(home, "local.json")
		t.Setenv("PRUSACTL_LOCAL_CONFIG", cfgPath)
		t.Setenv("PRUSACTL_LOCAL_TOKEN", "")
		t.Setenv("PRUSACTL_KEYRING", "")
		if err := os.WriteFile(filepath.Join(dir, "secrets.json"), []byte("{bad"), 0o600); err != nil {
			t.Fatal(err)
		}
		keyring.MockInit()
		t.Cleanup(keyring.MockInit)

		err = localCommand(context.Background(), pairNoOpenOptions(t), []string{"pair", srv.URL})
		assertErr(t, err, secret.ErrFileCleanup,
			[]string{"token was stored", "cleanup failed", "local config was not updated", "Revoke", `"test-app"`, `(ID "cred-9")`, srv.URL},
			[]string{"or revoke", "PRUSACTL_KEYRING=file", newToken})
		if got, terr := keyring.Get("prusactl", "local-token:"+srv.URL); terr != nil || got != newToken {
			t.Fatalf("keyring token = (%q, %v), want stored token kept", got, terr)
		}
		if _, serr := os.Stat(cfgPath); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("local.json should not be written: %v", serr)
		}
	})

	t.Run("config failure leaves token and advises manual cleanup", func(t *testing.T) {
		home := appdirtest.Use(t)
		srv := pairTestServer(t, cred)
		t.Setenv("PRUSACTL_LOCAL_CONFIG", filepath.Join(home, "missing", "local.json"))
		t.Setenv("PRUSACTL_LOCAL_TOKEN", "")
		t.Setenv("PRUSACTL_KEYRING", "file")

		err := localCommand(context.Background(), pairNoOpenOptions(t), []string{"pair", srv.URL})
		assertErr(t, err, nil,
			[]string{"saving the config", "Revoke", `"test-app"`, `(ID "cred-9")`, srv.URL, "local-token:" + srv.URL, "if unused", "fix the config error", "pair again"},
			[]string{"was removed", newToken})
		if got, terr := (local.Config{URL: srv.URL}).Token(); terr != nil || got != newToken {
			t.Fatalf("token = (%q, %v), want saved token kept", got, terr)
		}
	})
}
