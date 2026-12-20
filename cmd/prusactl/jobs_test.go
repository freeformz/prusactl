package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
)

func renderOut(fn func(io.Writer, map[string]any), raw string) string {
	var buf bytes.Buffer
	fn(&buf, decodeMap(json.RawMessage(raw)))
	return buf.String()
}

func TestRenderJobs(t *testing.T) {
	const rfc = "2026-08-26T09:14:05Z"
	localRFC := time.Date(2026, 8, 26, 9, 14, 5, 0, time.UTC).Local().Format(time.DateTime)
	connectStart := time.Unix(1790653558, 0).Local().Format(time.DateTime)

	out := renderOut(renderJobs, `{
		"via": "local",
		"current": {"id": "j-cur", "display_name": "Active", "state": "PRINTING", "started": "`+rfc+`"},
		"history": {"items": [
			{"id": "j-1", "display_name": "First", "path": "/usb/1.bgcode", "state": "FINISHED", "started": "`+rfc+`"},
			{"id": "j-2", "path": "/usb/2.bgcode", "state": "STOPPED", "started": "`+rfc+`"},
			{"id": "j-3", "state": "FINISHED", "started": "`+rfc+`"}
		], "cursor": "c2"}
	}`)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 7 {
		t.Fatalf("got %d lines, want 7:\n%s", len(lines), out)
	}
	if !strings.HasPrefix(lines[1], "j-cur") || !strings.Contains(lines[1], localRFC) || !strings.Contains(lines[1], "Active") {
		t.Errorf("current row = %q", lines[1])
	}
	if !strings.Contains(lines[2], "First") || !strings.Contains(lines[3], "/usb/2.bgcode") || !strings.HasSuffix(lines[4], " -") {
		t.Errorf("history rows = %q / %q / %q", lines[2], lines[3], lines[4])
	}
	if lines[6] != "next page: --cursor=c2" {
		t.Errorf("cursor line = %q", lines[6])
	}

	dashCursor := renderOut(renderJobs,
		`{"via":"local","history":{"items":[],"cursor":"-c2"}}`)
	if dashCursor != "No jobs.\n\nnext page: --cursor=-c2\n" {
		t.Errorf("dash cursor output = %q", dashCursor)
	}

	// Flattened current alone with null history.items must still render.
	solo := renderOut(renderJobs,
		`{"via":"local","current":{"id":"j-solo","display_name":"Solo","state":"PRINTING","started":"`+rfc+`"},"history":{"items":null,"cursor":""}}`)
	if strings.Contains(solo, "No jobs.") || !strings.Contains(solo, "Solo") {
		t.Errorf("current-only output = %q", solo)
	}
	if empty := renderOut(renderJobs,
		`{"via":"local","history":{"items":[],"cursor":""}}`); empty != "No jobs.\n" {
		t.Errorf("empty local output = %q", empty)
	}

	got := renderOut(renderJobs,
		`{"jobs":[{"id":59,"state":"FIN_OK","start":1790653558,"file":{"display_name":"part.bgcode"}},{"id":58,"state":"FIN_STOPPED","start":1790653558,"file":{"name":"fb.bgcode"}}]}`)
	want := fmt.Sprintf("%-8s %-12s %-20s %s\n%-8s %-12s %-20s %s\n%-8s %-12s %-20s %s\n",
		"ID", "STATE", "STARTED", "FILE", "59", "FIN_OK", connectStart, "part.bgcode", "58", "FIN_STOPPED", connectStart, "fb.bgcode")
	if got != want {
		t.Errorf("connect output =\n%q\nwant\n%q", got, want)
	}
	gotPaged := renderOut(renderJobs,
		`{"jobs":[{"id":59,"state":"FIN_OK","start":1790653558,"file":{"display_name":"part.bgcode"}}],"next_offset":10}`)
	if !strings.HasSuffix(gotPaged, "\n\nnext page: --offset 10\n") {
		t.Errorf("connect paged output = %q", gotPaged)
	}
	gotFallback := renderOut(renderJobs,
		`{"jobs":[{"id":59,"state":"FIN_OK","start":1790653558,"file":{"display_name":"part.bgcode"}}],"note":"used Prusa Connect because Prusa Connect Local returned 401 Unauthorized"}`)
	if !strings.HasSuffix(gotFallback, "\n\nused Prusa Connect because Prusa Connect Local returned 401 Unauthorized\n") {
		t.Errorf("connect fallback output = %q", gotFallback)
	}
}

func TestRenderJob(t *testing.T) {
	started := time.Date(2026, 8, 26, 9, 14, 5, 0, time.UTC).Local().Format(time.DateTime)
	ended := time.Date(2026, 8, 26, 10, 4, 5, 0, time.UTC).Local().Format(time.DateTime)
	connectStart := time.Unix(1790653558, 0).Local().Format(time.DateTime)

	got := renderOut(renderJob,
		`{"via":"local","job":{"id":"j-1","display_name":"Sample","state":"FINISHED","started":"2026-08-26T09:14:05Z","ended":"2026-08-26T10:04:05Z"}}`)
	if want := "Sample\n  job j-1, FINISHED\n  started " + started + "\n  ended   " + ended + "\n"; got != want {
		t.Errorf("local job =\n%q\nwant\n%q", got, want)
	}
	fb := renderOut(renderJob,
		`{"via":"local","job":{"id":"j-2","path":"/usb/fb.bgcode","state":"PRINTING","started":"2026-08-26T09:14:05Z"}}`)
	if !strings.HasPrefix(fb, "/usb/fb.bgcode\n") || strings.Contains(fb, "ended") {
		t.Errorf("local fallback job = %q", fb)
	}
	namelessLocal := renderOut(renderJob,
		`{"via":"local","job":{"id":"j-3","state":"FINISHED","started":"2026-08-26T09:14:05Z"}}`)
	if !strings.HasPrefix(namelessLocal, "-\n  job j-3, FINISHED\n") {
		t.Errorf("nameless local job = %q", namelessLocal)
	}
	conn := renderOut(renderJob,
		`{"id":59,"state":"FIN_OK","start":1790653558,"print_height":12.4,"file":{"display_name":"part.bgcode"}}`)
	if want := "part.bgcode\n  job 59, FIN_OK\n  started " + connectStart + "\n  printed 12.4 mm tall\n"; conn != want {
		t.Errorf("connect job =\n%q\nwant\n%q", conn, want)
	}
	// Only via=="local" unwraps a nested job object.
	connNested := renderOut(renderJob,
		`{"id":60,"state":"FIN_OK","job":{"id":"wrong","display_name":"Wrong","state":"STOPPED"}}`)
	if !strings.HasPrefix(connNested, "-\n  job 60, FIN_OK\n") {
		t.Errorf("connect job should not unwrap nested job = %q", connNested)
	}
}

func TestJobArgsAndListCursor(t *testing.T) {
	const uuid = "00000000-0000-7000-8000-000000000042"
	for _, tc := range []struct {
		flags     []string
		wantVia   string
		wantID    string
		wantJobID int64
		wantErr   string
	}{
		{flags: []string{uuid}, wantID: uuid},
		{flags: []string{"41"}, wantID: "41", wantJobID: 41},
		{flags: []string{"--via", "local", "41"}, wantVia: "local", wantID: "41"},
		{flags: []string{"--via", "connect", "41"}, wantVia: "connect", wantJobID: 41},
		{flags: []string{"--via", "direct", uuid}, wantVia: "direct", wantID: uuid},
		{flags: []string{"--via", "connect", uuid}, wantErr: "is not a job id"},
		{flags: []string{""}, wantErr: "cannot be empty"},
		{flags: []string{"--via", "local", "  "}, wantErr: "cannot be empty"},
		{flags: []string{"--cursor", "c1", uuid}, wantErr: "--cursor only applies"},
		{flags: []string{"--limit", "5", uuid}, wantErr: "--limit only applies"},
		{flags: []string{"--offset", "10", uuid}, wantErr: "--offset only applies"},
		{flags: []string{"--state", "FIN_OK", uuid}, wantErr: "--state only applies"},
	} {
		o, pos, err := lookup("jobs").parse(tc.flags)
		if err != nil {
			t.Fatalf("%v: %v", tc.flags, err)
		}
		got, err := jobArgs(o, pos[0])
		if tc.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("%v: err = %v, want %q", tc.flags, err, tc.wantErr)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%v: %v", tc.flags, err)
		}
		if via, ok := got["via"]; (tc.wantVia == "" && ok) || (tc.wantVia != "" && via != tc.wantVia) {
			t.Errorf("%v: via = %#v, want %q", tc.flags, via, tc.wantVia)
		}
		if id, ok := got["id"]; (tc.wantID == "" && ok) || (tc.wantID != "" && id != tc.wantID) {
			t.Errorf("%v: id = %#v, want %q", tc.flags, id, tc.wantID)
		}
		if jid, ok := got["job_id"]; (tc.wantJobID == 0 && ok) || (tc.wantJobID != 0 && jid != tc.wantJobID) {
			t.Errorf("%v: job_id = %#v, want %d", tc.flags, jid, tc.wantJobID)
		}
	}

	for _, tc := range []struct {
		flags      []string
		wantVia    string
		wantCursor string
	}{
		{flags: []string{"--cursor=-c2", "--limit", "5"}, wantCursor: "-c2"},
		{flags: []string{"--via", "local", "--cursor", "c2", "--limit", "5"}, wantVia: "local", wantCursor: "c2"},
		{flags: []string{"--via", "connect", "--cursor", "c2", "--limit", "5"}, wantVia: "connect", wantCursor: "c2"},
		{flags: []string{"--limit", "5"}},
	} {
		o, _, err := lookup("jobs").parse(tc.flags)
		if err != nil {
			t.Fatalf("%v: %v", tc.flags, err)
		}
		got, err := jobsListArgs(o)
		if err != nil {
			t.Fatalf("%v: %v", tc.flags, err)
		}
		if via, ok := got["via"]; (tc.wantVia == "" && ok) || (tc.wantVia != "" && via != tc.wantVia) {
			t.Errorf("%v: via = %#v, want %q", tc.flags, via, tc.wantVia)
		}
		if cur, ok := got["cursor"]; (tc.wantCursor == "" && ok) || (tc.wantCursor != "" && cur != tc.wantCursor) {
			t.Errorf("%v: cursor = %#v, want %q", tc.flags, cur, tc.wantCursor)
		}
		if got["limit"] != 5 {
			t.Errorf("%v: limit = %#v, want 5", tc.flags, got["limit"])
		}
	}
}
