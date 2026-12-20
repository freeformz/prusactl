package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/trevin-lee/prusactl/internal/link"
	"github.com/trevin-lee/prusactl/internal/local"
)

const localToken = "pcl-test-token"

// fakeLocal is a stand-in Prusa Connect Local server with one printer.
type fakeLocal struct {
	mu            sync.Mutex
	state         string
	calls         []string
	commands      []map[string]any // bodies POSTed to .../commands
	printed       []map[string]any // bodies POSTed to .../print
	query         map[string]string
	idle          bool
	devicesStatus int
	devicesBody   string
}

func (f *fakeLocal) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, r.Method+" "+r.URL.Path)
	if f.query == nil {
		f.query = map[string]string{}
	}
	f.query[r.URL.Path] = r.URL.RawQuery
	if r.Header.Get("Authorization") != "Bearer "+localToken {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"code":"core.auth/TOKEN_INVALID","title":"t","trace_id":"t1"}`)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	device := map[string]any{
		"id": "dev-1", "kind": "printer", "name": "Core One", "model": "CoreOne", "serial": "SN9", "connected": true,
		"state": map[string]any{"/state": f.state, "/temperature/bed": 59.9, "/temperature/bed_target": 60,
			"/tools/0/nozzle_temp": 214.8, "/tools/0/nozzle_target_temp": 215, "/job/time_printing": 1284},
		"job":   map[string]any{"id": "job-1", "display_name": "Benchy", "state": f.state, "progress": 37, "time_remaining_ms": 2160000, "running": true},
		"verbs": []string{"core.command.home", "core.command.pause_print", "core.command.resume_print", "core.command.set_chamber_led_intensity"},
	}
	switch {
	case r.URL.Path == "/api/v1/principal":
		fmt.Fprint(w, `{"principal":"user:admin","username":"admin"}`)
	case r.URL.Path == "/api/v1/devices" && f.devicesStatus != 0:
		w.WriteHeader(f.devicesStatus)
		fmt.Fprint(w, f.devicesBody)
	case r.URL.Path == "/api/v1/devices":
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{device}, "total": 1, "limit": 50, "offset": 0})
	case r.URL.Path == "/api/v1/devices/dev-1":
		_ = json.NewEncoder(w).Encode(device)
	case r.URL.Path == "/api/v1/devices/dev-1/capabilities":
		fmt.Fprint(w, `{"device_id":"dev-1","capability_epoch":1,"profile_matched":true,"capabilities":[
			{"key":"core.command.home","arguments":[{"name":"axis","key":"core.command.home#axis","type":"string","required":false,"enum":["X","XY","XYZ"]}]},
			{"key":"core.command.pause_print","arguments":[]},
			{"key":"core.command.resume_print","arguments":[]},
			{"key":"core.command.stop_print","arguments":[]},
			{"key":"core.command.set_chamber_led_intensity","arguments":[{"name":"chamber.led_intensity","key":"core.command.set_chamber_led_intensity#chamber.led_intensity","type":"integer","required":true,"minimum":0,"maximum":100,"unit":"percent"}]},
			{"key":"core.feature.camera","arguments":[]}]}`)
	case r.URL.Path == "/api/v1/devices/dev-1/commands" && r.Method == http.MethodPost:
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.commands = append(f.commands, body)
		fmt.Fprint(w, `{"ok":true,"command_id":"cmd-1","answer":"ok"}`)
	case r.URL.Path == "/api/v1/devices/dev-1/print" && r.Method == http.MethodPost:
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.printed = append(f.printed, body)
		f.state = "PRINTING"
		fmt.Fprintf(w, `{"path":%q,"command":{"ok":true,"command_id":"cmd-2"}}`, body["path"])
	case r.URL.Path == "/api/v1/devices/dev-1/files":
		fmt.Fprint(w, `{"directory":{"path":"usb","name":"usb","folder":true,"size":0,"read_only":false},
			"items":[{"path":"usb/a.bgcode","name":"a.bgcode","folder":false,"size":10,"read_only":false},
			         {"path":"usb/b.bgcode","name":"b.bgcode","folder":false,"size":20,"read_only":false}]}`)
	case r.URL.Path == "/api/v1/devices/dev-1/jobs":
		cur := `{"id":"00000000-0000-7000-8000-000000000010","display_name":"Benchy","path":"/usb/benchy.bgcode","state":"PRINTING","started":"2026-08-26T09:14:05Z"}`
		if f.idle {
			cur = `null`
		}
		fmt.Fprintf(w, `{"current":%s,"last":{"id":"00000000-0000-7000-8000-000000000001","display_name":"Bracket","path":"/usb/bracket.bgcode","state":"FINISHED","started":"2026-08-26T08:14:05Z"}}`, cur)
	case r.URL.Path == "/api/v1/devices/dev-1/jobs/history":
		if r.URL.Query().Get("cursor") == "next-1" {
			fmt.Fprint(w, `{"items":[{"id":"00000000-0000-7000-8000-000000000002","path":"/usb/clip.bgcode","state":"STOPPED","started":"2026-08-26T04:14:05Z"}],"cursor":"","limit":10}`)
			return
		}
		fmt.Fprint(w, `{"items":[{"id":"00000000-0000-7000-8000-000000000001","display_name":"Bracket","path":"/usb/bracket.bgcode","state":"FINISHED","started":"2026-08-26T08:14:05Z"}],"cursor":"next-1","limit":10}`)
	case r.URL.Path == "/api/v1/jobs/00000000-0000-7000-8000-000000000010":
		fmt.Fprint(w, `{"id":"00000000-0000-7000-8000-000000000010","device_id":"dev-1","display_name":"Benchy","path":"/usb/benchy.bgcode","state":"PRINTING","started":"2026-08-26T09:14:05Z"}`)
	case r.URL.Path == "/api/v1/jobs/job-other-device":
		fmt.Fprint(w, `{"id":"job-other-device","device_id":"dev-2","display_name":"Other","state":"FINISHED","started":"2026-08-26T09:14:05Z"}`)
	case r.URL.Path == "/api/v1/jobs/job-missing-device":
		fmt.Fprint(w, `{"id":"job-missing-device","display_name":"NoDevice","state":"FINISHED","started":"2026-08-26T09:14:05Z"}`)
	case r.URL.Path == "/api/v1/jobs/job-blank-device":
		fmt.Fprint(w, `{"id":"job-blank-device","device_id":"  ","display_name":"BlankDevice","state":"FINISHED","started":"2026-08-26T09:14:05Z"}`)
	case r.URL.Path == "/api/v1/cameras":
		fmt.Fprint(w, `{"items":[{"name":"cam1","type":"rtsp","device_id":"dev-1","formats":[],"serving":true,"snapshot":true,"stream":false,"watch":false}]}`)
	case r.URL.Path == "/api/v1/cameras/cam1/snapshot":
		w.Header().Set("Content-Type", "image/jpeg")
		w.Header().Set("Last-Modified", time.Now().UTC().Format(http.TimeFormat))
		_, _ = w.Write([]byte("\xff\xd8\xff\xe0fake-jpeg"))
	case r.URL.EscapedPath() == "/api/v1/files/a%23b%3Fc%25d%2Fe", r.URL.EscapedPath() == "/api/v1/files/usb/part..1.bgcode":
		fmt.Fprintf(w, `{"path":%q,"query":%q}`, r.URL.EscapedPath(), r.URL.RawQuery)
	case r.URL.Path == "/api/v1/no-such-route":
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `{"code":"core.validation/ROUTE_NOT_FOUND","title":"Not Found","trace_id":"t2"}`)
	default:
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `{"code":"core.printer/NOT_FOUND","title":"t"}`)
	}
}

func (f *fakeLocal) lastCommand() map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.commands) == 0 {
		return nil
	}
	return f.commands[len(f.commands)-1]
}

// localTools runs the MCP server with Prusa Connect Local paired to fl. With
// fp nil the direct route isn't set up, so tools fall through to the server.
func localTools(t *testing.T, fl *fakeLocal, fp *fakePrinter) *mcp.ClientSession {
	t.Helper()
	srv := httptest.NewServer(fl)
	t.Cleanup(srv.Close)
	lc := local.New(local.Config{URL: srv.URL}, localToken)
	direct := fp
	if direct == nil {
		direct = &fakePrinter{}
	}
	return connectToolsWith(t, direct, func(s *Server) {
		s.openLocal = func() (*local.Client, error) { return lc, nil }
		if fp == nil {
			s.link, s.linkErr = nil, link.ErrNotConfigured
			s.openLink = func() (*link.Client, error) { return nil, link.ErrNotConfigured }
		}
	})
}

func TestLocalRouteServesThePrinterWhenThereIsNoDirectRoute(t *testing.T) {
	cs := localTools(t, &fakeLocal{state: "PRINTING"}, nil)
	text, isErr := call(t, cs, "get_printer", map[string]any{})
	if isErr {
		t.Fatal(text)
	}
	var out struct {
		Via     string  `json:"via"`
		Printer string  `json:"printer"`
		Summary summary `json:"summary"`
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatal(err)
	}
	s := out.Summary
	if out.Via != "local" || out.Printer != "Core One" || s.State != "PRINTING" {
		t.Fatalf("got %s", text)
	}
	if s.Nozzle == nil || s.Nozzle.Actual != 214.8 || s.Bed == nil || *s.Bed.Target != 60 {
		t.Fatalf("temperatures: %s", text)
	}
	if s.Job == nil || s.Job.Name != "Benchy" || *s.Job.TimeRemaining != 2160 || *s.Job.TimeElapsed != 1284 || s.Job.EndsAt == "" {
		t.Fatalf("job: %s", text)
	}
}

func TestDirectRouteStaysFirst(t *testing.T) {
	fl := &fakeLocal{state: "IDLE"}
	cs := localTools(t, fl, &fakePrinter{state: "IDLE"})
	text, isErr := call(t, cs, "get_printer", map[string]any{})
	if isErr || !strings.Contains(text, `"via":"direct"`) {
		t.Fatalf("get_printer: %s", text)
	}
	if len(fl.calls) != 0 {
		t.Fatalf("the local server was asked although the printer answered: %v", fl.calls)
	}
	// via=local forces it.
	if text, isErr := call(t, cs, "get_printer", map[string]any{"via": "local"}); isErr || !strings.Contains(text, `"via":"local"`) {
		t.Fatalf("via=local: %s", text)
	}
}

func TestLocalCommandsAreVerbsWithTextArguments(t *testing.T) {
	fl := &fakeLocal{state: "IDLE"}
	cs := localTools(t, fl, nil)
	text, isErr := call(t, cs, "send_command", map[string]any{"command": "SET_CHAMBER_LED_INTENSITY", "kwargs": map[string]any{"chamber.led_intensity": 50}})
	if isErr {
		t.Fatal(text)
	}
	got := fl.lastCommand()
	args, _ := got["args"].(map[string]any)
	if got["verb"] != "core.command.set_chamber_led_intensity" || args["chamber.led_intensity"] != "50" {
		t.Fatalf("sent %v", got)
	}
	if !strings.Contains(text, `"command_id":"cmd-1"`) || !strings.Contains(text, `"via":"local"`) {
		t.Fatalf("result: %s", text)
	}

	text, isErr = call(t, cs, "send_command", map[string]any{"command": "BEEP"})
	if !isErr || !strings.Contains(text, "does not support BEEP") || !strings.Contains(text, "SET_CHAMBER_LED_INTENSITY") {
		t.Fatalf("unknown command: %s", text)
	}

	text, isErr = call(t, cs, "list_supported_commands", map[string]any{})
	if isErr || !strings.Contains(text, `"command":"HOME"`) || strings.Contains(text, "core.feature.camera") {
		t.Fatalf("list: %s", text)
	}
	if !strings.Contains(text, `"allowed":false,"args":[],"command":"STOP_PRINT"`) {
		t.Fatalf("stop_print should be listed and not allowed for this token: %s", text)
	}
}

func TestLocalPlateCheck(t *testing.T) {
	fl := &fakeLocal{state: "FINISHED"}
	cs := localTools(t, fl, nil)
	text, isErr := call(t, cs, "send_command", map[string]any{"command": "home", "kwargs": map[string]any{"axis": "XYZ"}})
	if !isErr || !strings.Contains(text, "plate_clear") {
		t.Fatalf("HOME after a finished print: %s", text)
	}
	if fl.lastCommand() != nil {
		t.Fatal("homed without plate_clear")
	}
	if text, isErr := call(t, cs, "start_print", map[string]any{"path": "/usb/a.bgcode"}); !isErr || !strings.Contains(text, "plate_clear") {
		t.Fatalf("start_print after a finished print: %s", text)
	}
	text, isErr = call(t, cs, "start_print", map[string]any{"path": "/usb/a.bgcode", "plate_clear": true})
	if isErr || !strings.Contains(text, `"printing":true`) {
		t.Fatalf("start_print: %s", text)
	}
	if len(fl.printed) != 1 || fl.printed[0]["path"] != "/usb/a.bgcode" {
		t.Fatalf("printed %v", fl.printed)
	}
}

func TestLocalControlPrint(t *testing.T) {
	fl := &fakeLocal{state: "PRINTING"}
	cs := localTools(t, fl, nil)
	if text, isErr := call(t, cs, "control_print", map[string]any{"action": "resume"}); !isErr || !strings.Contains(text, "only a paused print resumes") {
		t.Fatalf("resume while printing: %s", text)
	}
	text, isErr := call(t, cs, "control_print", map[string]any{"action": "pause"})
	if isErr || fl.lastCommand()["verb"] != "core.command.pause_print" || !strings.Contains(text, `"state_before":"PRINTING"`) {
		t.Fatalf("pause: %s / %v", text, fl.lastCommand())
	}
	fl.state = "IDLE"
	if text, isErr := call(t, cs, "control_print", map[string]any{"action": "stop"}); !isErr || !strings.Contains(text, "no job to stop") {
		t.Fatalf("stop while idle: %s", text)
	}
}

func TestLocalCameraAndFiles(t *testing.T) {
	fl := &fakeLocal{state: "IDLE"}
	cs := localTools(t, fl, nil)
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_camera_snapshot", Arguments: map[string]any{}})
	if err != nil || res.IsError {
		t.Fatalf("snapshot: %v %+v", err, res)
	}
	var sawImage bool
	for _, c := range res.Content {
		if img, ok := c.(*mcp.ImageContent); ok && img.MIMEType == "image/jpeg" {
			sawImage = true
		}
	}
	if !sawImage {
		t.Fatal("no image")
	}

	text, isErr := call(t, cs, "list_printer_files", map[string]any{"path": "/usb", "limit": 1})
	if isErr || !strings.Contains(text, "usb/a.bgcode") || strings.Contains(text, "usb/b.bgcode") || !strings.Contains(text, `"next_offset":1`) {
		t.Fatalf("files: %s", text)
	}
	if q := fl.query["/api/v1/devices/dev-1/files"]; q != "path=usb" {
		t.Fatalf("asked for %q, want the storage-prefixed path=usb", q)
	}
}

func TestLocalStatusNeverShowsTheToken(t *testing.T) {
	cs := localTools(t, &fakeLocal{state: "IDLE"}, nil)
	text, isErr := call(t, cs, "connection_status", map[string]any{})
	if isErr || !strings.Contains(text, `"local":{`) || !strings.Contains(text, `"user":"admin"`) {
		t.Fatalf("status: %s", text)
	}
	if strings.Contains(text, localToken) {
		t.Fatal("the token is in the status")
	}
	text, isErr = call(t, cs, "api_request", map[string]any{"path": "/api/v1/principal", "via": "local"})
	if isErr || !strings.Contains(text, `"via":"local"`) || !strings.Contains(text, "user:admin") {
		t.Fatalf("api_request via=local: %s", text)
	}
	text, isErr = call(t, cs, "api_request", map[string]any{"path": "/api/v1/no-such-route", "via": "local"})
	if !isErr || !strings.Contains(text, "core.validation/ROUTE_NOT_FOUND") || !strings.Contains(text, "t2") || strings.Contains(text, "changed its API") {
		t.Fatalf("api_request route-not-found: isErr=%v text=%s", isErr, text)
	}
}

func TestAPIRequestLocalValidationAndToolProse(t *testing.T) {
	fl := &fakeLocal{state: "IDLE"}
	cs := localTools(t, fl, nil)

	tools, err := cs.ListTools(t.Context(), &mcp.ListToolsParams{})
	if err != nil {
		t.Fatal(err)
	}
	var desc string
	for _, tool := range tools.Tools {
		if tool.Name == "api_request" {
			desc = tool.Description
		}
	}
	if desc == "" || strings.Contains(desc, "/openapi.json") {
		t.Fatalf("api_request description = %q, must not point to /openapi.json", desc)
	}

	text, isErr := call(t, cs, "api_request", map[string]any{"path": "/api/v1/files/usb/part..1.bgcode", "via": "local"})
	if isErr || !strings.Contains(text, `"path":"/api/v1/files/usb/part..1.bgcode"`) {
		t.Fatalf("part..1 via local: isErr=%v text=%s", isErr, text)
	}
	text, isErr = call(t, cs, "api_request", map[string]any{"path": "/api/v1/files/a%23b%3Fc%25d%2Fe?limit=5&tag=a&tag=b", "via": "local"})
	if isErr || !strings.Contains(text, `"path":"/api/v1/files/a%23b%3Fc%25d%2Fe"`) || !strings.Contains(text, "limit=5") || !strings.Contains(text, "tag=a") || !strings.Contains(text, "tag=b") {
		t.Fatalf("escaped via local: isErr=%v text=%s", isErr, text)
	}

	before := len(fl.calls)
	for _, p := range []string{
		"http://evil.invalid/api/v1/devices",
		"//evil.invalid/api/v1/devices",
		"//user@/api/v1/devices",
		"/%61pi/v1/devices",
		"/api%2fv1/devices",
		"/api%2Fv1/devices",
		"/%61pp/printers",
		"/app%2fprinters",
		"/api/v1/../devices",
		"/api/v1/%2e%2e/devices",
		"/api/v1/a%2f..%2fb",
		`/api/v1/..\devices`,
		"/api/v1/..%5cdevices",
		"/api/v1/a%5cb",
		"/openapi.json",
		"/app/printers",
	} {
		text, isErr := call(t, cs, "api_request", map[string]any{"path": p, "via": "local"})
		if !isErr || !strings.Contains(text, "must start with /api/") {
			t.Errorf("api_request via=local %q: isErr=%v text=%s", p, isErr, text)
		}
	}
	if len(fl.calls) != before {
		t.Fatalf("rejected paths reached local server: %v", fl.calls[before:])
	}
}

func TestLocalJobs(t *testing.T) {
	fl := &fakeLocal{state: "PRINTING"}
	cs := localTools(t, fl, nil)

	decode := func(text string, isErr bool) map[string]json.RawMessage {
		t.Helper()
		var m map[string]json.RawMessage
		if isErr || json.Unmarshal([]byte(text), &m) != nil {
			t.Fatalf("list_jobs: isErr=%v text=%s", isErr, text)
		}
		return m
	}
	text, isErr := call(t, cs, "list_jobs", map[string]any{})
	active := decode(text, isErr)
	var cur struct {
		ID          string
		DisplayName string `json:"display_name"`
		Current     json.RawMessage
	}
	if _, last := active["last"]; last || json.Unmarshal(active["current"], &cur) != nil ||
		cur.ID != "00000000-0000-7000-8000-000000000010" || cur.DisplayName != "Benchy" || len(cur.Current) != 0 ||
		!strings.Contains(text, `"via":"local"`) || !strings.Contains(text, `"cursor":"next-1"`) {
		t.Fatalf("active list_jobs: %s", text)
	}
	fl.idle = true
	text, isErr = call(t, cs, "list_jobs", map[string]any{})
	idle := decode(text, isErr)
	if _, hasCur := idle["current"]; hasCur || idle["last"] != nil || !strings.Contains(text, `"items"`) {
		t.Fatalf("idle list_jobs: %s", text)
	}
	for _, tc := range []struct {
		args    map[string]any
		wantErr string
	}{
		{map[string]any{"offset": 10}, "not an offset"},
		{map[string]any{"states": []string{"FIN_OK"}}, "leave states out"},
	} {
		if text, isErr = call(t, cs, "list_jobs", tc.args); !isErr || !strings.Contains(text, tc.wantErr) {
			t.Fatalf("local list_jobs %v: isErr=%v text=%s", tc.args, isErr, text)
		}
	}
	text, isErr = call(t, cs, "list_jobs", map[string]any{"cursor": "next-1"})
	if isErr || strings.Contains(text, `"current"`) || !strings.Contains(text, "/usb/clip.bgcode") {
		t.Fatalf("list_jobs cursor: %s", text)
	}
	if q := fl.query["/api/v1/devices/dev-1/jobs/history"]; q != "cursor=next-1&limit=10" {
		t.Fatalf("history query = %q", q)
	}
	if text, isErr = call(t, cs, "get_job", map[string]any{"id": "00000000-0000-7000-8000-000000000010"}); isErr || !strings.Contains(text, `"via":"local"`) || !strings.Contains(text, `"display_name":"Benchy"`) {
		t.Fatalf("get_job: %s", text)
	}
	for _, tc := range []struct{ id, wantErr string }{
		{"job-other-device", `belongs to device "dev-2"`},
		{"job-missing-device", `without "device_id"`},
		{"job-blank-device", `without "device_id"`},
		{"  ", "pass id"},
	} {
		if text, isErr = call(t, cs, "get_job", map[string]any{"id": tc.id}); !isErr || !strings.Contains(text, tc.wantErr) {
			t.Fatalf("local get_job %q: isErr=%v text=%s", tc.id, isErr, text)
		}
	}

	// On Connect: uppercase state filters, next_offset, reject cursor/uuid/empty, accept numeric job_id.
	fc := &fakeConnect{state: "IDLE", jobs: []map[string]any{{"id": 59, "state": "FIN_OK"}, {"id": 58, "state": "FIN_STOPPED"}, {"id": 57, "state": "FIN_ERROR"}}}
	cc := connectConnectTools(t, fc)
	text, isErr = call(t, cc, "list_jobs", map[string]any{"via": "connect", "states": []string{"fin_ok", "printing"}, "limit": 1, "offset": 0})
	vals, err := url.ParseQuery(fc.jobsQuery)
	if isErr || err != nil || !strings.Contains(text, `"next_offset":1`) || strings.Contains(text, `"note"`) ||
		!reflect.DeepEqual(vals["state"], []string{"FIN_OK", "PRINTING"}) || vals.Get("limit") != "1" {
		t.Fatalf("connect list_jobs: isErr=%v err=%v query=%q text=%s", isErr, err, fc.jobsQuery, text)
	}
	if text, isErr = call(t, cc, "list_jobs", map[string]any{"via": "connect", "limit": 1, "offset": 2}); isErr || strings.Contains(text, `"next_offset"`) {
		t.Fatalf("connect last page list_jobs: isErr=%v text=%s", isErr, text)
	}
	if text, isErr = call(t, cc, "list_jobs", map[string]any{"via": "connect", "cursor": "next-1"}); !isErr || !strings.Contains(text, "not cursor") {
		t.Fatalf("connect list_jobs with cursor: isErr=%v text=%s", isErr, text)
	}
	for name, args := range map[string]map[string]any{"uuid": {"via": "connect", "id": "00000000-0000-7000-8000-000000000010"}, "empty": {"id": " "}} {
		if text, isErr = call(t, cc, "get_job", args); !isErr || !strings.Contains(text, "pass job_id") {
			t.Fatalf("connect get_job %s: isErr=%v text=%s", name, isErr, text)
		}
	}
	if text, isErr = call(t, cc, "get_job", map[string]any{"job_id": 59, "id": "59"}); isErr || !strings.Contains(text, `"id":59`) {
		t.Fatalf("connect get_job numeric: isErr=%v text=%s", isErr, text)
	}
}

func TestJobsLocalOnlyInputsAndFallbackNote(t *testing.T) {
	lsrv := httptest.NewServer(&fakeLocal{state: "IDLE", devicesStatus: http.StatusUnauthorized, devicesBody: `{"code":"core.auth/TOKEN_INVALID","title":"bad ` + localToken + `"}`})
	t.Cleanup(lsrv.Close)
	lc := local.New(local.Config{URL: lsrv.URL}, localToken)
	fc := &fakeConnect{state: "IDLE", jobs: []map[string]any{{"id": 59, "state": "FIN_OK"}}}
	cs := connectConnectTools(t, fc, func(s *Server) { s.openLocal = func() (*local.Client, error) { return lc, nil } })

	for _, tc := range []struct {
		tool string
		args map[string]any
	}{
		{"list_jobs", map[string]any{"cursor": "next-1"}},
		{"get_job", map[string]any{"id": "00000000-0000-7000-8000-000000000010"}},
	} {
		if text, isErr := call(t, cs, tc.tool, tc.args); !isErr || !strings.Contains(text, "401 Unauthorized") {
			t.Fatalf("%s with failing local: isErr=%v text=%s", tc.tool, isErr, text)
		}
	}
	if fc.jobsQuery != "" {
		t.Fatalf("local-only input fell back to Connect: query=%q", fc.jobsQuery)
	}
	if text, isErr := call(t, cs, "list_jobs", map[string]any{}); isErr || !strings.Contains(text, `"id":59`) || !strings.Contains(text, "Prusa Connect Local returned 401 Unauthorized") || strings.Contains(text, localToken) {
		t.Fatalf("plain list_jobs fallback: isErr=%v text=%s", isErr, text)
	}
	fc.jobsBody = "null"
	if text, isErr := call(t, cs, "list_jobs", map[string]any{}); isErr || text != "null" {
		t.Fatalf("null Connect fallback: isErr=%v text=%s", isErr, text)
	}
	fc.jobsBody = ""
	if text, isErr := call(t, cs, "list_jobs", map[string]any{"via": "connect"}); isErr || !strings.Contains(text, `"id":59`) || strings.Contains(text, `"note"`) {
		t.Fatalf("explicit via=connect list_jobs: isErr=%v text=%s", isErr, text)
	}

	noLocal := connectConnectTools(t, &fakeConnect{state: "IDLE"})
	for _, tc := range []struct {
		tool string
		args map[string]any
	}{
		{"list_jobs", map[string]any{"cursor": "next-1"}},
		{"get_job", map[string]any{"id": "00000000-0000-7000-8000-000000000010"}},
	} {
		if text, isErr := call(t, noLocal, tc.tool, tc.args); !isErr || !strings.Contains(text, "no Prusa Connect Local server is paired") {
			t.Fatalf("%s without local: isErr=%v text=%s", tc.tool, isErr, text)
		}
	}

	for _, tc := range []struct {
		err  error
		want string
	}{
		{&local.APIError{Status: 500, Problem: local.Problem{Code: "secret-code", Title: "secret-title", Detail: "secret-detail"}, Body: "secret-body"}, "used Prusa Connect because Prusa Connect Local returned 500 Internal Server Error"},
		{&local.APIError{Status: 499, Body: "secret-body"}, "used Prusa Connect because Prusa Connect Local returned HTTP 499"},
		{errors.New("secret-raw-error"), "used Prusa Connect because Prusa Connect Local failed"},
	} {
		if got := localFallbackNote(tc.err); got != tc.want || strings.Contains(got, "secret") {
			t.Errorf("localFallbackNote(%v) = %q, want %q", tc.err, got, tc.want)
		}
	}
}
