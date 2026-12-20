package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/trevin-lee/prusactl/internal/local"
	"github.com/trevin-lee/prusactl/internal/secret"
)

// localCommand pairs prusactl with a Prusa Connect Local server, or forgets it.
func localCommand(ctx context.Context, o options, pos []string) error {
	act, rest, err := action("local", pos, "pair", "forget")
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return errors.New("local: usage: prusactl local pair ADDRESS | prusactl local forget (see `prusactl help local`)")
	}
	if act == "forget" {
		if len(rest) > 0 || o.given("name") || o.given("read-only") || o.given("no-open") {
			return errors.New("local forget: takes no arguments or flags")
		}
		cfg, err := local.Saved()
		if errors.Is(err, local.ErrNotConfigured) {
			fmt.Println("No Prusa Connect Local server is paired.")
			return nil
		}
		if err := local.Forget(); err != nil {
			return err
		}
		fmt.Printf("Forgot %s and its token. Revoke the token in the server's web app too.\n", cfg.URL)
		return nil
	}

	if len(rest) != 1 {
		return errors.New("local pair: usage: prusactl local pair [flags] ADDRESS, e.g. http://prusa-connect.local:8080")
	}
	origin, err := local.NormalizeURL(rest[0])
	if err != nil {
		return err
	}
	name := strings.TrimSpace(o.str("name"))
	if name == "" {
		name = "prusactl"
	}
	scopes := []string{local.ScopeRead, local.ScopeOperate}
	if o.on("read-only") {
		scopes = []string{local.ScopeRead}
	}
	cfg := local.Config{URL: origin}
	c := local.New(cfg, "")
	c.UserAgent = "prusactl/" + buildVersion()
	p, err := c.StartPairing(ctx, name, scopes)
	if err != nil {
		return fmt.Errorf("asking %s for a token: %w", origin, err)
	}
	link, err := verificationLink(origin, p)
	if err != nil {
		return err
	}
	// The link goes to stdout on a line of its own, so a script or an agent
	// can pick it out; everything around it goes to stderr.
	fmt.Fprintf(os.Stderr, "Open this link, sign in to the server, check that it shows the code %s, and approve %q (%s):\n",
		p.UserCode, name, strings.Join(scopes, ", "))
	fmt.Println(link)
	if !o.on("no-open") && openBrowser(link) == nil {
		fmt.Fprintln(os.Stderr, "(Opened it in your browser.)")
	}
	fmt.Fprintf(os.Stderr, "Waiting for the approval (up to %s)...\n", time.Duration(p.ExpiresIn)*time.Second)
	cred, err := c.WaitForApproval(ctx, p, nil)
	if err != nil {
		return err
	}
	cfg.Subject, cfg.Scopes, cfg.ExpiresAt = cred.Subject, cred.Scopes, cred.ExpiresAt
	if err := cfg.SaveToken(cred.Token); err != nil {
		return saveTokenErr(origin, cred, name, err)
	}
	prev, prevErr := local.Saved()
	if err := local.Save(cfg); err != nil {
		return saveConfigErr(origin, cred, name, err)
	}
	if prevErr == nil && prev.URL != cfg.URL {
		// One server at a time: don't leave the old token behind.
		_ = local.Config{URL: prev.URL}.DeleteToken()
		fmt.Printf("This replaces %s.\n", prev.URL)
	}
	fmt.Printf("Paired with %s (%s). The token is saved in %s", origin, strings.Join(cred.Scopes, ", "), secret.Where())
	if !cred.ExpiresAt.IsZero() {
		fmt.Printf(" and works until %s", cred.ExpiresAt.Local().Format(time.DateOnly))
	}
	fmt.Println(".")
	return nil
}

// verificationLink resolves the server's pairing URL against the trusted origin.
// Relative paths and matching-host URLs (including http behind an HTTPS proxy)
// keep their path and query on origin; other hosts and schemes are rejected.
func verificationLink(origin string, p *local.Pairing) (string, error) {
	base, err := url.Parse(origin)
	if err != nil || base.Host == "" || (base.Scheme != "http" && base.Scheme != "https") {
		return "", fmt.Errorf("invalid server origin: %q", origin)
	}
	raw := strings.TrimSpace(p.VerificationURIComplete)
	if raw == "" {
		raw = strings.TrimSpace(p.VerificationURI)
	}
	if raw == "" {
		return "", fmt.Errorf("%s answered the pairing request without a verification link", local.Service)
	}
	if strings.Contains(raw, "\\") {
		return "", fmt.Errorf("%s returned an invalid verification link", local.Service)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.User != nil {
		return "", fmt.Errorf("%s returned an invalid verification link", local.Service)
	}
	if u.Scheme == "" && u.Host == "" {
		if strings.HasPrefix(u.Path, "//") || (u.Path == "" && u.RawQuery == "") {
			return "", fmt.Errorf("%s returned an invalid verification link", local.Service)
		}
		return base.ResolveReference(u).String(), nil
	}
	if u.Scheme == "" {
		return "", fmt.Errorf("%s returned a verification link without a scheme", local.Service)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("%s returned a verification link with unsupported scheme %q", local.Service, u.Scheme)
	}
	// Defense in depth: only open links on the origin the user chose, so a
	// misconfigured proxy or hostile server cannot redirect approval elsewhere.
	if !strings.EqualFold(u.Hostname(), base.Hostname()) {
		return "", fmt.Errorf("%s returned a verification link for unexpected host %q (expected %q)",
			local.Service, u.Host, base.Host)
	}
	if u.Scheme == "https" && base.Scheme == "http" {
		// Keep HTTPS rather than downgrading. Treat omitted and explicit
		// standard ports (80/443) consistently and reject mismatched ports.
		basePort, linkPort := effectivePort(base), effectivePort(u)
		if basePort == "80" && linkPort == "443" {
			host := base.Hostname()
			if strings.Contains(host, ":") {
				host = "[" + host + "]"
			}
			u.Host = host
		} else if linkPort == basePort {
			u.Host = net.JoinHostPort(base.Hostname(), linkPort)
		} else {
			return "", fmt.Errorf("%s returned a verification link for unexpected host %q (expected %q)",
				local.Service, u.Host, base.Host)
		}
	} else {
		u.Scheme = base.Scheme
		u.Host = base.Host
	}
	return u.String(), nil
}

// effectivePort returns u's explicit port, or the standard port for http/https.
func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}

// credentialLabel names the approved credential using only public fields
// (never its token).
func credentialLabel(cred *local.Credential, fallback string) string {
	var name, id string
	if cred != nil {
		name = strings.TrimSpace(cred.Name)
		id = strings.TrimSpace(cred.ID)
	}
	if name == "" {
		name = strings.TrimSpace(fallback)
	}
	label := "the credential"
	if name != "" {
		label = fmt.Sprintf("the %q credential", name)
	}
	if id != "" {
		label += fmt.Sprintf(" (ID %q)", id)
	}
	return label
}

// saveTokenErr explains how to recover after saving an approved token fails.
func saveTokenErr(origin string, cred *local.Credential, fallbackName string, err error) error {
	label := credentialLabel(cred, fallbackName)
	if errors.Is(err, secret.ErrFileCleanup) {
		return fmt.Errorf("saving the token: %w; pairing was approved and the token was stored, but cleanup failed (local config was not updated). Revoke %s under api credentials at %s, fix the file error, and pair again",
			err, label, origin)
	}
	remedy := "Fix the credential storage error"
	if errors.Is(err, secret.ErrKeyring) {
		remedy = "Fix the credential store error or explicitly opt in to PRUSACTL_KEYRING=file (plaintext secrets.json, mode 0600),"
	}
	return fmt.Errorf("saving the token: %w; pairing was approved. Revoke %s under api credentials at %s. %s and pair again",
		err, label, origin, remedy)
}

// saveConfigErr explains how to recover after saving local.json fails
// following token approval and storage.
func saveConfigErr(origin string, cred *local.Credential, fallbackName string, err error) error {
	label := credentialLabel(cred, fallbackName)
	where := secret.Where()
	account := "local-token:" + origin
	return fmt.Errorf("saving the config: %w; pairing was approved and the token was saved in %s. Revoke %s under api credentials at %s, manually remove entry %q from %s if unused, fix the config error, and pair again",
		err, where, label, origin, account, where)
}
