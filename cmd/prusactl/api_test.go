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

func callAPI(t *testing.T, cc *connect.Client, lc *link.Client, args ...string) (string, string, error) {
	t.Helper()
	dir := t.TempDir()
	outF, e1 := os.Create(filepath.Join(dir, "out"))
	errF, e2 := os.Create(filepath.Join(dir, "err"))
	if e1 != nil || e2 != nil {
		t.Fatalf("temp stdio: %v %v", e1, e2)
	}
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = outF, errF
	err := apiCommand(context.Background(), cc, lc, nil, args)
	os.Stdout, os.Stderr = oldOut, oldErr
	outF.Close()
	errF.Close()
	out, _ := os.ReadFile(outF.Name())
	errB, _ := os.ReadFile(errF.Name())
	return string(out), string(errB), err
}

func TestAPIViaLocal(t *testing.T) {
	isolateAPI(t)
	forbid := fakeServer(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected non-local call: %s %s", r.Method, r.URL.RequestURI())
		w.WriteHeader(http.StatusInternalServerError)
	})
	t.Setenv("PRUSA_CONNECT_URL", forbid.URL)
	lc := link.New(link.Config{Host: forbid.URL, Auth: link.AuthAPIKey}, "unused")
	cc := connect.New(staticToken("unused"), "prusactl/test")

	var redirectCalls atomic.Int32
	redir := fakeServer(t, func(http.ResponseWriter, *http.Request) { redirectCalls.Add(1) })
	var method, uri, auth, ua, ct, body string
	localSrv := fakeServer(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		method, uri, auth, ua, ct, body = r.Method, r.URL.RequestURI(), r.Header.Get("Authorization"), r.Header.Get("User-Agent"), r.Header.Get("Content-Type"), string(b)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/devices":
			fmt.Fprint(w, `{"items":[{"id":"dev-1"}]}`)
		case "/api/v1/devices/dev-1/commands":
			w.WriteHeader(http.StatusCreated)
			fmt.Fprint(w, `{"ok":true}`)
		case "/api/v1/secrets":
			fmt.Fprint(w, `{"api_key":"k-secret","token":"t-secret","password":"pw-secret"}`)
		case "/api/v1/redirect":
			http.Redirect(w, r, redir.URL+"/steal", http.StatusFound)
		}
	})
	ctx := context.Background()
	if err := apiCommand(ctx, cc, lc, nil, []string{"--via", "local", "/api/v1/devices"}); !errors.Is(err, local.ErrNotConfigured) {
		t.Fatalf("unpaired err = %v", err)
	}
	t.Setenv("PRUSACTL_LOCAL_URL", localSrv.URL)
	if err := apiCommand(ctx, cc, lc, nil, []string{"--via", "local", "/api/v1/devices"}); err == nil || !strings.Contains(err.Error(), "no saved token") {
		t.Fatalf("missing token err = %v", err)
	}
	t.Setenv("PRUSACTL_LOCAL_TOKEN", "pcl-test-token")

	if out, errOut, err := callAPI(t, cc, lc, "--via", "local", "/api/v1/devices?limit=5&tag=a&tag=b"); err != nil || method != "GET" || uri != "/api/v1/devices?limit=5&tag=a&tag=b" || auth != "Bearer pcl-test-token" || !strings.HasPrefix(ua, "prusactl/") || !strings.Contains(out, `"dev-1"`) || !strings.Contains(errOut, "200 OK") {
		t.Fatalf("GET: err=%v %s %s auth=%q ua=%q out=%q err=%q", err, method, uri, auth, ua, out, errOut)
	}
	payload := `{"verb":"core.command.home","args":{"axis":"XY"}}`
	if out, errOut, err := callAPI(t, cc, lc, "POST", "/api/v1/devices/dev-1/commands", payload, "--via", "local"); err != nil || method != "POST" || ct != "application/json" || body != payload || !strings.Contains(out, `"ok": true`) || !strings.Contains(errOut, "201 Created") {
		t.Fatalf("POST: err=%v %s ct=%q body=%q out=%q err=%q", err, method, ct, body, out, errOut)
	}
	for _, raw := range []bool{false, true} {
		args := []string{"--via", "local", "/api/v1/secrets"}
		if raw {
			args = []string{"--via", "local", "--raw", "/api/v1/secrets"}
		}
		out, errOut, err := callAPI(t, cc, lc, args...)
		leaked := strings.Contains(out, "k-secret") || strings.Contains(out, "t-secret") || strings.Contains(out, "pw-secret")
		if err != nil || leaked != raw || strings.Contains(out, "[redacted]") == raw || strings.Contains(errOut, "--raw") == raw {
			t.Fatalf("raw=%v: err=%v out=%q err=%q", raw, err, out, errOut)
		}
	}
	if err := apiCommand(ctx, cc, lc, nil, []string{"--via", "local", "/api/v1/redirect"}); !local.IsStatus(err, http.StatusFound) || redirectCalls.Load() != 0 {
		t.Fatalf("redirect: err=%v calls=%d", err, redirectCalls.Load())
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

	if out, _, err := callAPI(t, cc, lc, "/api/v1/files/usb/part..1.bgcode"); err != nil || !strings.Contains(out, `"route": "direct"`) || !strings.Contains(out, "part..1.bgcode") || directCalls.Load() != 1 || cloudCalls.Load() != 0 {
		t.Fatalf("default /api: err=%v out=%q direct=%d cloud=%d", err, out, directCalls.Load(), cloudCalls.Load())
	}
	if out, _, err := callAPI(t, cc, lc, "/app/printers"); err != nil || !strings.Contains(out, `"route": "cloud"`) || directCalls.Load() != 1 || cloudCalls.Load() != 1 {
		t.Fatalf("default /app: err=%v out=%q direct=%d cloud=%d", err, out, directCalls.Load(), cloudCalls.Load())
	}
	if noDirect := errors.New("no direct printer"); !errors.Is(apiCommand(ctx, cc, nil, noDirect, []string{"/api/v1/status"}), noDirect) {
		t.Fatal("missing direct did not return lcErr")
	}
	for _, p := range []string{"http://evil.invalid/api/v1/devices", "//evil.invalid/api/v1/devices", "//user@/api/v1/devices", "/api/v1/../devices", "/api/v1/%2e%2e/devices", `/api/v1/..\devices`, "/api/v1/..%5cdevices", "/openapi.json"} {
		if err := apiCommand(ctx, cc, lc, nil, []string{"GET", p}); err == nil || !strings.Contains(err.Error(), "must start with /api/") {
			t.Errorf("GET %q: err = %v", p, err)
		}
	}
	for _, tc := range [][3]string{{"local", "/app/printers", "must start with /api/"}, {"direct", "/api/v1/status", "--via is local or left out"}, {"", "/api/v1/devices", "--via is local or left out"}} {
		if err := apiCommand(ctx, cc, lc, nil, []string{"--via", tc[0], tc[1]}); err == nil || !strings.Contains(err.Error(), tc[2]) {
			t.Errorf("--via %q %q: err = %v", tc[0], tc[1], err)
		}
	}
	if directCalls.Load() != 1 || cloudCalls.Load() != 1 {
		t.Fatalf("rejected calls hit servers: direct=%d cloud=%d", directCalls.Load(), cloudCalls.Load())
	}
}
