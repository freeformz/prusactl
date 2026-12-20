package local

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/trevin-lee/prusactl/internal/compat"
)

const testToken = "pcl_test_token_value"

// fakeServer answers the pairing operations the way Prusa Connect Local does:
// pending until approved, slow_down when polled too soon, then the credential
// once.
type fakeServer struct {
	mu        sync.Mutex
	polls     int
	approveAt int    // the poll that sees the approval; 0 never
	deny      bool   // deny instead of approve
	slowAt    int    // the poll answered with slow_down
	asked     string // the body of the pairing request
}

func problem(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"code":%q,"title":"t","params":{},"retryable":false,"trace_id":"abc123","status":%d}`, code, status)
}

func (f *fakeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.URL.Path {
	case "/api/v1/auth/app-pairings":
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		b, _ := json.Marshal(body)
		f.asked = string(b)
		w.WriteHeader(http.StatusCreated)
		fmt.Fprint(w, `{"device_code":"dev-1","user_code":"ABCD-EFGH","verification_uri":"/pair","verification_uri_complete":"/pair?code=ABCD-EFGH","expires_in":600,"interval":1}`)
	case "/api/v1/auth/app-pairings/token":
		if r.Header.Get("Authorization") != "" {
			problem(w, http.StatusBadRequest, "test/SENT_A_TOKEN")
			return
		}
		f.polls++
		switch {
		case f.polls == f.slowAt:
			problem(w, http.StatusBadRequest, codeSlowDown)
		case f.polls == f.approveAt && f.deny:
			problem(w, http.StatusBadRequest, codeDenied)
		case f.polls == f.approveAt:
			fmt.Fprintf(w, `{"id":"c1","name":"prusactl","subject":"user:admin","scopes":["read","operate"],"origin":"app_pairing","created_at":"2026-12-11T00:00:00Z","expires_at":"2027-12-11T00:00:00Z","token":%q,"access_token":"jwt"}`, testToken)
		case f.polls > f.approveAt && f.approveAt > 0:
			problem(w, http.StatusBadRequest, codeUnknown)
		default:
			problem(w, http.StatusBadRequest, codePending)
		}
	case "/api/v1/principal":
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			problem(w, http.StatusUnauthorized, "core.auth/TOKEN_INVALID")
			return
		}
		fmt.Fprint(w, `{"principal":"user:admin","username":"admin"}`)
	case "/api/v1/redirect":
		http.Redirect(w, r, "http://elsewhere.invalid/", http.StatusFound)
	default:
		problem(w, http.StatusNotFound, "core.validation/ROUTE_NOT_FOUND")
	}
}

func newFake(t *testing.T, f *fakeServer) *Client {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return New(Config{URL: srv.URL}, "")
}

// instant replaces the poll interval's wait, and records the intervals asked for.
type instant struct{ waits []time.Duration }

func (i *instant) sleep(d time.Duration) <-chan time.Time {
	i.waits = append(i.waits, d)
	c := make(chan time.Time, 1)
	c <- time.Now()
	return c
}

func TestPairingWaitsForApprovalAndBacksOff(t *testing.T) {
	f := &fakeServer{approveAt: 4, slowAt: 2}
	c := newFake(t, f)
	p, err := c.StartPairing(context.Background(), "prusactl", []string{ScopeRead, ScopeOperate})
	if err != nil {
		t.Fatal(err)
	}
	if p.UserCode != "ABCD-EFGH" || p.DeviceCode != "dev-1" {
		t.Fatalf("pairing = %+v", p)
	}
	if !strings.Contains(f.asked, `"app_name":"prusactl"`) || !strings.Contains(f.asked, `"scopes":["read","operate"]`) {
		t.Fatalf("asked for %s", f.asked)
	}
	var clock instant
	cred, err := c.WaitForApproval(context.Background(), p, clock.sleep)
	if err != nil {
		t.Fatal(err)
	}
	if cred.Token != testToken || cred.Subject != "user:admin" || cred.ExpiresAt.Year() != 2027 {
		t.Fatalf("credential = %+v", cred)
	}
	want := []time.Duration{time.Second, time.Second, 6 * time.Second, 6 * time.Second}
	if fmt.Sprint(clock.waits) != fmt.Sprint(want) {
		t.Fatalf("waited %v, want %v (slow_down adds five seconds)", clock.waits, want)
	}
}

func TestPairingDenied(t *testing.T) {
	f := &fakeServer{approveAt: 2, deny: true}
	c := newFake(t, f)
	p, err := c.StartPairing(context.Background(), "prusactl", []string{ScopeRead})
	if err != nil {
		t.Fatal(err)
	}
	var clock instant
	if _, err := c.WaitForApproval(context.Background(), p, clock.sleep); !errors.Is(err, ErrDenied) {
		t.Fatalf("err = %v, want ErrDenied", err)
	}
}

func TestPairingGivesUpWhenCancelled(t *testing.T) {
	c := newFake(t, &fakeServer{})
	p, err := c.StartPairing(context.Background(), "prusactl", []string{ScopeRead})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	never := func(time.Duration) <-chan time.Time { return nil }
	if _, err := c.WaitForApproval(ctx, p, never); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

func TestProblemsNameTheCodeAndNeverTheToken(t *testing.T) {
	f := &fakeServer{}
	srv := httptest.NewServer(f)
	defer srv.Close()
	c := New(Config{URL: srv.URL}, "wrong-token-value")
	_, err := c.WhoAmI(context.Background())
	if !IsStatus(err, http.StatusUnauthorized) || !IsCode(err, "core.auth/TOKEN_INVALID") {
		t.Fatalf("err = %v", err)
	}
	msg := err.Error()
	if !strings.Contains(msg, "core.auth/TOKEN_INVALID") || !strings.Contains(msg, "abc123") || !strings.Contains(msg, "prusactl local pair") {
		t.Fatalf("message lacks the code, trace id or the fix: %s", msg)
	}
	if strings.Contains(msg, "wrong-token-value") {
		t.Fatal("the token leaked into the error")
	}

	good := New(Config{URL: srv.URL}, testToken)
	me, err := good.WhoAmI(context.Background())
	if err != nil || me.Username != "admin" {
		t.Fatalf("WhoAmI = %+v, %v", me, err)
	}
}

func TestTheTokenStaysOnTheServer(t *testing.T) {
	c := newFake(t, &fakeServer{})
	c.token = testToken
	for _, p := range []string{"http://elsewhere.invalid/api/v1/devices", "//elsewhere.invalid/x", "api/v1/devices"} {
		if _, err := c.Do(context.Background(), Request{Method: http.MethodGet, Path: p}); err == nil || !strings.Contains(err.Error(), "not a path on the server") {
			t.Errorf("%s: err = %v", p, err)
		}
	}
	// A redirect is answered as the error it is, not followed.
	if _, err := c.Do(context.Background(), Request{Method: http.MethodGet, Path: "/api/v1/redirect"}); !IsStatus(err, http.StatusFound) {
		t.Fatalf("redirect: %v", err)
	}
}

func TestNormalizeURL(t *testing.T) {
	for in, want := range map[string]string{
		"prusa-connect.local:8080":            "http://prusa-connect.local:8080",
		"https://prusa-connect.local/app/x":   "https://prusa-connect.local",
		" http://prusa-connect.local:8080/  ": "http://prusa-connect.local:8080",
	} {
		if got, err := NormalizeURL(in); err != nil || got != want {
			t.Errorf("NormalizeURL(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "ftp://x", "http://user:pass@prusa-connect.local"} {
		if _, err := NormalizeURL(bad); err == nil {
			t.Errorf("NormalizeURL(%q) should fail", bad)
		}
	}
}

func TestManualRouteNotFound(t *testing.T) {
	c := newFake(t, &fakeServer{})
	_, err := c.Do(context.Background(), Request{Method: http.MethodGet, Path: "/api/v1/missing"})
	if !compat.Is(err) || !IsCode(err, "core.validation/ROUTE_NOT_FOUND") {
		t.Fatalf("built-in route err = %v, want compat wrapping ROUTE_NOT_FOUND", err)
	}
	_, err = c.Do(context.Background(), Request{Method: http.MethodGet, Path: "/api/v1/missing", Manual: true})
	if compat.Is(err) || !IsStatus(err, http.StatusNotFound) || !IsCode(err, "core.validation/ROUTE_NOT_FOUND") {
		t.Fatalf("manual route err = %v, want raw APIError", err)
	}
	if msg := err.Error(); !strings.Contains(msg, "core.validation/ROUTE_NOT_FOUND") || !strings.Contains(msg, "abc123") || strings.Contains(msg, "changed its API") {
		t.Fatalf("manual route msg = %q", msg)
	}
}

func TestManualValidationFields(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusBadRequest)
		switch r.URL.Path {
		case "/api/v1/invalid":
			fmt.Fprint(w, `{"code":"core.validation/INVALID_ARGUMENT","title":"Validation failed","params":{"field":"axis","api_key":"k-secret","device_code":"d-secret","url":"rtsp://u:pw@192.168.1.5/live","note":"do-not-dump"},"errors":[{"field":"ignored","message":"do-not-dump"}],"trace_id":"tr-val"}`)
		case "/api/v1/fields":
			fmt.Fprintf(w, `{"code":"core.validation/INVALID_ARGUMENT","title":"Validation failed","params":{"fields":["axis","rtsp://u:pw@192.168.1.5/live","items[0].name","bad value",%q,"axis"]},"trace_id":"tr-list"}`, strings.Repeat("a", 65))
		case "/api/v1/empty":
			fmt.Fprint(w, `{"code":"core.validation/INVALID_ARGUMENT","title":"Bad","params":{},"trace_id":"tr-empty"}`)
		case "/api/v1/unsafe":
			fmt.Fprint(w, `{"code":"core.validation/INVALID_ARGUMENT","title":"Bad","params":{"field":"secret value","extra":"raw-data"},"trace_id":"tr-unsafe"}`)
		case "/api/v1/auth":
			fmt.Fprint(w, `{"code":"core.auth/TOKEN_INVALID","title":"Denied","params":{"field":"axis"},"trace_id":"tr-auth"}`)
		case "/api/v1/route":
			fmt.Fprint(w, `{"code":"core.validation/ROUTE_NOT_FOUND","title":"Not Found","params":{"field":"axis"},"trace_id":"tr-route"}`)
		}
	}))
	t.Cleanup(srv.Close)
	c := New(Config{URL: srv.URL}, testToken)

	// Automatic calls must not change error formatting.
	_, err := c.Do(context.Background(), Request{Method: http.MethodPost, Path: "/api/v1/invalid"})
	if msg := err.Error(); strings.Contains(msg, "fields=") || strings.Contains(msg, "axis") || !strings.Contains(msg, "[trace tr-val]") {
		t.Fatalf("automatic error changed: %s", msg)
	}

	_, err = c.Do(context.Background(), Request{Method: http.MethodPost, Path: "/api/v1/invalid", Manual: true})
	if !IsStatus(err, http.StatusBadRequest) || !IsCode(err, "core.validation/INVALID_ARGUMENT") {
		t.Fatalf("invalid err = %v", err)
	}
	msg := err.Error()
	if !strings.Contains(msg, "fields=axis [trace tr-val]") {
		t.Errorf("msg = %q, want safe field name only", msg)
	}
	for _, forbid := range []string{"params=", "errors=", "api_key", "k-secret", "device_code", "d-secret", "pw@", "do-not-dump", "ignored"} {
		if strings.Contains(msg, forbid) {
			t.Errorf("msg leaked %q: %s", forbid, msg)
		}
	}

	_, err = c.Do(context.Background(), Request{Method: http.MethodPost, Path: "/api/v1/fields", Manual: true})
	if msg := err.Error(); !strings.Contains(msg, "fields=axis, items[0].name [trace tr-list]") {
		t.Fatalf("fields list msg = %q", msg)
	}

	for _, tc := range []struct {
		path, trace string
	}{
		{"/api/v1/empty", "[trace tr-empty]"},
		{"/api/v1/unsafe", "[trace tr-unsafe]"},
		{"/api/v1/auth", "[trace tr-auth]"},
		{"/api/v1/route", "[trace tr-route]"},
	} {
		_, err = c.Do(context.Background(), Request{Method: http.MethodPost, Path: tc.path, Manual: true})
		if msg := err.Error(); strings.Contains(msg, "fields=") || strings.Contains(msg, "secret value") || strings.Contains(msg, "raw-data") || !strings.Contains(msg, tc.trace) {
			t.Errorf("%s msg = %q", tc.path, msg)
		}
	}
}
