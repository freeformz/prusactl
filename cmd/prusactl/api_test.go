package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/trevin-lee/prusactl/internal/appdir/appdirtest"
	"github.com/trevin-lee/prusactl/internal/compat"
	"github.com/trevin-lee/prusactl/internal/connect"
	"github.com/trevin-lee/prusactl/internal/link"
	"github.com/trevin-lee/prusactl/internal/local"
)

type staticToken string

func (t staticToken) AccessToken(context.Context) (string, error) { return string(t), nil }
func (staticToken) Invalidate(string)                             {}

func isolateAPI(t *testing.T) {
	t.Helper()
	home := appdirtest.Use(t)
	t.Setenv("PRUSACTL_KEYRING", "file")
	t.Setenv("PRUSACTL_CONFIG", filepath.Join(home, "config.json"))
	t.Setenv("PRUSACTL_LOCAL_CONFIG", filepath.Join(home, "local.json"))
	t.Setenv("PRUSACTL_LOCAL_URL", "")
	t.Setenv("PRUSACTL_LOCAL_TOKEN", "")
}

func fakeServer(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

func captureStdio(t *testing.T, fn func() error) (string, string, error) {
	t.Helper()
	dir := t.TempDir()
	outF, err := os.Create(filepath.Join(dir, "out"))
	if err != nil {
		t.Fatalf("temp stdout: %v", err)
	}
	errF, err := os.Create(filepath.Join(dir, "err"))
	if err != nil {
		outF.Close()
		t.Fatalf("temp stderr: %v", err)
	}
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = outF, errF
	err = func() error {
		defer func() {
			os.Stdout, os.Stderr = oldOut, oldErr
			outF.Close()
			errF.Close()
		}()
		return fn()
	}()
	out, _ := os.ReadFile(outF.Name())
	errB, _ := os.ReadFile(errF.Name())
	return string(out), string(errB), err
}

func callAPI(t *testing.T, cc *connect.Client, openLink func() (*link.Client, error), args ...string) (string, string, error) {
	t.Helper()
	return captureStdio(t, func() error {
		return apiCommand(context.Background(), cc, openLink, args)
	})
}

func TestAPIViaLocal(t *testing.T) {
	isolateAPI(t)
	forbid := fakeServer(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected non-local call: %s %s", r.Method, r.URL.RequestURI())
		w.WriteHeader(http.StatusInternalServerError)
	})
	t.Setenv("PRUSA_CONNECT_URL", forbid.URL)
	noOpen := func() (*link.Client, error) {
		t.Error("unexpected link.Open call")
		return nil, errors.New("unexpected link.Open call")
	}
	cc := connect.New(staticToken("unused"), "prusactl/test")

	var redirectCalls atomic.Int32
	redir := fakeServer(t, func(http.ResponseWriter, *http.Request) { redirectCalls.Add(1) })
	var method, uri, auth, ua, ct, body string
	localSrv := fakeServer(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		method, uri, auth, ua, ct, body = r.Method, r.URL.RequestURI(), r.Header.Get("Authorization"), r.Header.Get("User-Agent"), r.Header.Get("Content-Type"), string(b)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.EscapedPath() {
		case "/api/v1/devices":
			fmt.Fprint(w, `{"items":[{"id":"dev-1"}]}`)
		case "/api/v1/devices/dev-1/commands":
			w.WriteHeader(http.StatusCreated)
			fmt.Fprint(w, `{"ok":true}`)
		case "/api/v1/files/a%23b%3Fc%25d%2Fe", "/api/v1/files/usb/part..1.bgcode":
			fmt.Fprint(w, `{"ok":true}`)
		case "/api/v1/secrets":
			fmt.Fprint(w, `{"api_key":"k-secret","token":"t-secret","password":"pw-secret","device_code":"dev-secret","user_code":"ABCD-EFGH"}`)
		case "/api/v1/secrets-truncated":
			fmt.Fprint(w, `{"user_code":"ABCD-EFGH","device_code":"dev-secret`)
		case "/api/v1/missing":
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"code":"core.validation/ROUTE_NOT_FOUND","title":"Not Found","trace_id":"tr-404"}`)
		case "/api/v1/redirect":
			http.Redirect(w, r, redir.URL+"/steal", http.StatusFound)
		}
	})
	ctx := context.Background()
	if err := apiCommand(ctx, cc, noOpen, []string{"--via", "local", "/api/v1/devices"}); !errors.Is(err, local.ErrNotConfigured) {
		t.Fatalf("unpaired err = %v", err)
	}
	t.Setenv("PRUSACTL_LOCAL_URL", localSrv.URL)
	if err := apiCommand(ctx, cc, noOpen, []string{"--via", "local", "/api/v1/devices"}); err == nil || !strings.Contains(err.Error(), "no saved token") {
		t.Fatalf("missing token err = %v", err)
	}
	t.Setenv("PRUSACTL_LOCAL_TOKEN", "pcl-test-token")

	if out, errOut, err := callAPI(t, cc, noOpen, "--via", "local", "/api/v1/devices?limit=5&tag=a&tag=b"); err != nil || method != "GET" || uri != "/api/v1/devices?limit=5&tag=a&tag=b" || auth != "Bearer pcl-test-token" || !strings.HasPrefix(ua, "prusactl/") || !strings.Contains(out, `"dev-1"`) || !strings.Contains(errOut, "200 OK") {
		t.Fatalf("GET: err=%v %s %s auth=%q ua=%q out=%q err=%q", err, method, uri, auth, ua, out, errOut)
	}
	for _, viaArgs := range [][]string{{"--via=local", "/api/v1/secrets"}, {"--via", "LOCAL", "/api/v1/secrets"}} {
		out, errOut, err := callAPI(t, cc, noOpen, viaArgs...)
		leaked := strings.Contains(out, "k-secret") || strings.Contains(out, "t-secret") || strings.Contains(out, "pw-secret") || strings.Contains(out, "dev-secret")
		if err != nil || leaked || !strings.Contains(out, "[redacted]") || !strings.Contains(out, `"user_code": "ABCD-EFGH"`) || !strings.Contains(errOut, "--raw") {
			t.Fatalf("%v: err=%v out=%q err=%q", viaArgs, err, out, errOut)
		}
	}
	if out, _, err := callAPI(t, cc, noOpen, "--via=local", "/api/v1/files/usb/part..1.bgcode"); err != nil || uri != "/api/v1/files/usb/part..1.bgcode" || !strings.Contains(out, `"ok": true`) {
		t.Fatalf("part..1 GET: err=%v uri=%q out=%q", err, uri, out)
	}
	escapedURI := "/api/v1/files/a%23b%3Fc%25d%2Fe?limit=5&tag=a&tag=b"
	if out, _, err := callAPI(t, cc, noOpen, "--via", "local", escapedURI); err != nil || uri != escapedURI || !strings.Contains(out, `"ok": true`) {
		t.Fatalf("escaped GET: err=%v uri=%q want=%q out=%q", err, uri, escapedURI, out)
	}
	for _, p := range []string{"/%61pi/v1/devices", "/api%2fv1/devices", "/api%2Fv1/devices", "/api/v1/a%2f..%2fb", "/api/v1/a%5cb"} {
		if err := apiCommand(ctx, cc, noOpen, []string{"--via", "local", p}); err == nil || !strings.Contains(err.Error(), "must start with /api/") {
			t.Errorf("--via local %q: err = %v", p, err)
		}
	}
	payload := `{"verb":"core.command.home","args":{"axis":"XY"}}`
	if out, errOut, err := callAPI(t, cc, noOpen, "POST", "/api/v1/devices/dev-1/commands", payload, "--via", "local"); err != nil || method != "POST" || ct != "application/json" || body != payload || !strings.Contains(out, `"ok": true`) || !strings.Contains(errOut, "201 Created") {
		t.Fatalf("POST: err=%v %s ct=%q body=%q out=%q err=%q", err, method, ct, body, out, errOut)
	}
	for _, raw := range []bool{false, true} {
		args := []string{"--via", "local", "/api/v1/secrets"}
		if raw {
			args = []string{"--via", "local", "--raw", "/api/v1/secrets"}
		}
		out, errOut, err := callAPI(t, cc, noOpen, args...)
		leaked := strings.Contains(out, "k-secret") || strings.Contains(out, "t-secret") || strings.Contains(out, "pw-secret") || strings.Contains(out, "dev-secret")
		if err != nil || leaked != raw || strings.Contains(out, "[redacted]") == raw || !strings.Contains(out, `"user_code": "ABCD-EFGH"`) || strings.Contains(errOut, "--raw") == raw {
			t.Fatalf("raw=%v: err=%v out=%q err=%q", raw, err, out, errOut)
		}
	}
	out, errOut, err := callAPI(t, cc, noOpen, "--via", "local", "/api/v1/secrets-truncated")
	if err != nil || strings.Contains(out, "dev-secret") || !strings.Contains(out, `"device_code":"[redacted]"`) || !strings.Contains(out, `"user_code":"ABCD-EFGH"`) || !strings.Contains(errOut, "--raw") {
		t.Fatalf("truncated redaction: err=%v out=%q err=%q", err, out, errOut)
	}
	if err := apiCommand(ctx, cc, noOpen, []string{"--via", "local", "/api/v1/missing"}); compat.Is(err) || !local.IsStatus(err, http.StatusNotFound) || !local.IsCode(err, "core.validation/ROUTE_NOT_FOUND") || !strings.Contains(err.Error(), "tr-404") || strings.Contains(err.Error(), "changed its API") {
		t.Fatalf("route-not-found err = %v", err)
	}
	if err := apiCommand(ctx, cc, noOpen, []string{"--via", "local", "/api/v1/redirect"}); !local.IsStatus(err, http.StatusFound) || redirectCalls.Load() != 0 {
		t.Fatalf("redirect: err=%v calls=%d", err, redirectCalls.Load())
	}
}

func TestAPIViaLocalSkipsDirectSecretLookup(t *testing.T) {
	isolateAPI(t)
	localSrv := fakeServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"items":[]}`)
	})
	t.Setenv("PRUSACTL_LOCAL_URL", localSrv.URL)
	t.Setenv("PRUSACTL_LOCAL_TOKEN", "pcl-test-token")

	// No direct config file at all.
	if out, _, err := captureStdio(t, func() error {
		return run(context.Background(), []string{"api", "--via", "local", "/api/v1/devices"})
	}); err != nil || !strings.Contains(out, `"items"`) {
		t.Fatalf("no direct config: err=%v out=%q", err, out)
	}

	// Direct config present without a saved secret; link.Open would fail.
	if err := link.SaveConfig(link.Config{Host: "http://127.0.0.1:1", Auth: link.AuthAPIKey}); err != nil {
		t.Fatal(err)
	}
	if _, err := link.Open(); err == nil {
		t.Fatal("expected link.Open to fail without a direct secret")
	}
	if out, _, err := captureStdio(t, func() error {
		return run(context.Background(), []string{"api", "--via", "local", "/api/v1/devices"})
	}); err != nil || !strings.Contains(out, `"items"`) {
		t.Fatalf("direct config missing secret: err=%v out=%q", err, out)
	}
}

func TestAPIDefaultRoutingAndValidation(t *testing.T) {
	isolateAPI(t)
	var directCalls, cloudCalls atomic.Int32
	routeSrv := func(name string, calls *atomic.Int32) *httptest.Server {
		return fakeServer(t, func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			fmt.Fprintf(w, `{"route":%q,"path":%q}`, name, r.URL.Path)
		})
	}
	direct, cloud := routeSrv("direct", &directCalls), routeSrv("cloud", &cloudCalls)
	localSrv := fakeServer(t, func(_ http.ResponseWriter, r *http.Request) { t.Errorf("unexpected local call: %s", r.URL.Path) })
	t.Setenv("PRUSA_CONNECT_URL", cloud.URL)
	t.Setenv("PRUSACTL_LOCAL_URL", localSrv.URL)
	t.Setenv("PRUSACTL_LOCAL_TOKEN", "pcl-test-token")
	lc, cc, ctx := link.New(link.Config{Host: direct.URL, Auth: link.AuthAPIKey}, "unused"), connect.New(staticToken("unused"), "prusactl/test"), context.Background()
	openLink := func() (*link.Client, error) { return lc, nil }

	if out, _, err := callAPI(t, cc, openLink, "/api/v1/files/usb/part..1.bgcode"); err != nil || !strings.Contains(out, `"route": "direct"`) || !strings.Contains(out, "part..1.bgcode") || directCalls.Load() != 1 || cloudCalls.Load() != 0 {
		t.Fatalf("default /api: err=%v out=%q direct=%d cloud=%d", err, out, directCalls.Load(), cloudCalls.Load())
	}
	if out, _, err := callAPI(t, cc, openLink, "/app/printers"); err != nil || !strings.Contains(out, `"route": "cloud"`) || directCalls.Load() != 1 || cloudCalls.Load() != 1 {
		t.Fatalf("default /app: err=%v out=%q direct=%d cloud=%d", err, out, directCalls.Load(), cloudCalls.Load())
	}
	noDirect := errors.New("no direct printer")
	if !errors.Is(apiCommand(ctx, cc, func() (*link.Client, error) { return nil, noDirect }, []string{"/api/v1/status"}), noDirect) {
		t.Fatal("missing direct did not return lcErr")
	}
	for _, p := range []string{"http://evil.invalid/api/v1/devices", "//evil.invalid/api/v1/devices", "//user@/api/v1/devices", "/%61pi/v1/devices", "/api%2fv1/devices", "/api%2Fv1/devices", "/%61pp/printers", "/app%2fprinters", "/api/v1/../devices", "/api/v1/%2e%2e/devices", `/api/v1/..\devices`, "/api/v1/..%5cdevices", "/openapi.json"} {
		if err := apiCommand(ctx, cc, openLink, []string{"GET", p}); err == nil || !strings.Contains(err.Error(), "must start with /api/") {
			t.Errorf("GET %q: err = %v", p, err)
		}
	}
	for _, tc := range [][3]string{{"local", "/app/printers", "must start with /api/"}, {"direct", "/api/v1/status", "--via is local or left out"}, {"", "/api/v1/devices", "--via is local or left out"}} {
		if err := apiCommand(ctx, cc, openLink, []string{"--via", tc[0], tc[1]}); err == nil || !strings.Contains(err.Error(), tc[2]) {
			t.Errorf("--via %q %q: err = %v", tc[0], tc[1], err)
		}
	}
	if directCalls.Load() != 1 || cloudCalls.Load() != 1 {
		t.Fatalf("rejected calls hit servers: direct=%d cloud=%d", directCalls.Load(), cloudCalls.Load())
	}
}
