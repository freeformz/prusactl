// Package local is a client for Prusa Connect Local, the self-hosted server
// Prusa publishes for running printers without the cloud. It serves a
// documented REST API under /api/v1 (its OpenAPI document is at
// /openapi.json on the server), and an app gets a bearer token for it by
// pairing: the server shows the request to a person, who approves it in the
// server's web app (RFC 8628, the device authorization grant).
package local

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/trevin-lee/prusactl/internal/compat"
	"github.com/trevin-lee/prusactl/internal/hint"
	"github.com/trevin-lee/prusactl/internal/redact"
)

// Service names the server in messages.
const Service = "Prusa Connect Local"

// Client calls one Prusa Connect Local server.
type Client struct {
	Config    Config
	token     string
	HTTP      *http.Client
	UserAgent string
}

// New builds a client for cfg with its bearer token. token may be empty for
// the operations the server answers without a credential (pairing, health).
func New(cfg Config, token string) *Client {
	return &Client{Config: cfg, token: token, HTTP: &http.Client{
		Timeout: 60 * time.Second,
		// The API never redirects; following one could carry the token to
		// another host.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// Open loads the paired server and its token.
func Open() (*Client, error) {
	cfg, err := Load()
	if err != nil {
		return nil, err
	}
	token, err := cfg.Token()
	if err != nil {
		return nil, err
	}
	return New(cfg, token), nil
}

// Same reports whether o talks to the same server with the same token.
func (c *Client) Same(o *Client) bool {
	return c != nil && o != nil && c.Config.URL == o.Config.URL && c.token == o.token
}

// Problem is the RFC 9457 problem document every failure carries.
type Problem struct {
	Code    string          `json:"code"`
	Title   string          `json:"title"`
	Detail  string          `json:"detail"`
	TraceID string          `json:"trace_id"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// APIError is a non-2xx response.
type APIError struct {
	Method, Path string
	Status       int
	Problem      Problem
	Body         string // when the body wasn't a problem document
	manual       bool
}

func (e *APIError) Error() string {
	msg := fmt.Sprintf("%s: %s %s -> %d %s", Service, e.Method, e.Path, e.Status, http.StatusText(e.Status))
	switch {
	case e.Problem.Code != "":
		msg += ": " + e.Problem.Code
		if t := firstOf(e.Problem.Detail, e.Problem.Title); t != "" {
			msg += " (" + redact.Text(t) + ")"
		}
		if e.manual {
			if f := validationFields(e.Problem); f != "" {
				msg += " fields=" + f
			}
		}
		if e.Problem.TraceID != "" {
			msg += " [trace " + e.Problem.TraceID + "]"
		}
	case strings.TrimSpace(e.Body) != "":
		b := redact.Text(strings.TrimSpace(e.Body))
		if len(b) > 1000 {
			b = b[:1000] + "…"
		}
		msg += ": " + b
	}
	if e.Status == http.StatusUnauthorized {
		msg += "; the saved token was not accepted (revoked or expired?): " + hint.Local()
	}
	return msg
}

var safeFieldName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.\[\]-]{0,63}$`)

func validationFields(p Problem) string {
	if !strings.HasPrefix(p.Code, "core.validation/") || p.Code == "core.validation/ROUTE_NOT_FOUND" || len(p.Params) == 0 {
		return ""
	}
	var params struct {
		Field  string   `json:"field"`
		Fields []string `json:"fields"`
	}
	if json.Unmarshal(p.Params, &params) != nil {
		return ""
	}
	var names []string
	add := func(s string) {
		if safeFieldName.MatchString(s) && !slices.Contains(names, s) {
			names = append(names, s)
		}
	}
	add(params.Field)
	for _, f := range params.Fields {
		add(f)
	}
	return strings.Join(names, ", ")
}

func firstOf(s ...string) string {
	for _, v := range s {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// IsStatus reports whether err is an APIError with the given status.
func IsStatus(err error, status int) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Status == status
}

// IsCode reports whether err is an APIError carrying the given problem code.
func IsCode(err error, code string) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Problem.Code == code
}

// Request describes one call.
type Request struct {
	Method string
	Path   string // "/api/v1/..."
	Query  url.Values
	JSON   any // marshalled as the body
	Header http.Header
	Manual bool // caller-supplied path: return ROUTE_NOT_FOUND as *APIError, not *compat.Error
}

// Do performs req and returns the response with its body unread; the caller
// must close it. Non-2xx responses are returned as *APIError.
func (c *Client) Do(ctx context.Context, req Request) (*http.Response, error) {
	if !strings.HasPrefix(req.Path, "/") || strings.HasPrefix(req.Path, "//") {
		// Only paths on this server: the token must never go anywhere else.
		return nil, fmt.Errorf("%s: %q is not a path on the server", Service, req.Path)
	}
	u := c.Config.URL + req.Path
	if len(req.Query) > 0 {
		u += "?" + req.Query.Encode()
	}
	var body io.Reader
	if req.JSON != nil {
		b, err := json.Marshal(req.JSON)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(b)
	}
	hr, err := http.NewRequestWithContext(ctx, req.Method, u, body)
	if err != nil {
		return nil, err
	}
	for k, vs := range req.Header {
		for _, v := range vs {
			hr.Header.Add(k, v)
		}
	}
	if body != nil {
		hr.Header.Set("Content-Type", "application/json")
	}
	if hr.Header.Get("Accept") == "" {
		hr.Header.Set("Accept", "application/json")
	}
	if c.token != "" {
		hr.Header.Set("Authorization", "Bearer "+c.token)
	}
	if c.UserAgent != "" {
		hr.Header.Set("User-Agent", c.UserAgent)
	}
	resp, err := c.HTTP.Do(hr)
	if err != nil {
		return nil, fmt.Errorf("%s: %s %s: %w", Service, req.Method, req.Path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		apiErr := &APIError{Method: req.Method, Path: req.Path, Status: resp.StatusCode, manual: req.Manual}
		if json.Unmarshal(b, &apiErr.Problem) != nil || apiErr.Problem.Code == "" {
			apiErr.Problem = Problem{}
			apiErr.Body = string(b)
		}
		if apiErr.Problem.Code == "core.validation/ROUTE_NOT_FOUND" && !req.Manual {
			return nil, &compat.Error{Service: Service, Detail: fmt.Sprintf("%s %s is no longer an endpoint", req.Method, req.Path), Err: apiErr}
		}
		return nil, apiErr
	}
	return resp, nil
}

// JSON performs req and decodes a JSON response into out (which may be nil,
// or a *json.RawMessage to keep the payload verbatim).
func (c *Client) JSON(ctx context.Context, req Request, out any) error {
	resp, err := c.Do(ctx, req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	if len(bytes.TrimSpace(b)) == 0 {
		if raw, ok := out.(*json.RawMessage); ok {
			*raw = json.RawMessage("null")
		}
		return nil
	}
	if err := json.Unmarshal(b, out); err != nil {
		return &compat.Error{Service: Service, Detail: fmt.Sprintf("%s %s returned data in a different format (%v)", req.Method, req.Path, err), Err: err}
	}
	return nil
}

// Get is shorthand for a GET returning JSON.
func (c *Client) Get(ctx context.Context, path string, query url.Values, out any) error {
	return c.JSON(ctx, Request{Method: http.MethodGet, Path: path, Query: query}, out)
}

// Post is shorthand for a POST of a JSON body returning JSON.
func (c *Client) Post(ctx context.Context, path string, body, out any) error {
	return c.JSON(ctx, Request{Method: http.MethodPost, Path: path, JSON: body}, out)
}

// PathEscape escapes one path segment.
func PathEscape(s string) string { return url.PathEscape(s) }
