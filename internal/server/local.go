package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/trevin-lee/prusactl/internal/hint"
	"github.com/trevin-lee/prusactl/internal/link"
	"github.com/trevin-lee/prusactl/internal/local"
)

// Prusa Connect Local is a third route: Prusa's self-hosted server, which a
// printer registers with instead of the cloud. It reaches the printer from
// wherever the server is reachable, and serves the things PrusaLink can't:
// the camera, firmware commands (chamber light, heating, moving), print
// history and the dialog buttons. It is tried after the direct route and
// before Prusa Connect, and via=local forces it.

// localTTL is how long an opened local client is reused before the saved
// pairing is read again, so `prusactl local pair` or `local forget` run while
// the MCP server is up takes effect without a restart.
const localTTL = 30 * time.Second

// lcl returns the Prusa Connect Local client, or nil and why there is none.
func (s *Server) lcl() (*local.Client, error) {
	s.localMu.Lock()
	defer s.localMu.Unlock()
	if s.openLocal == nil {
		if s.localClient != nil {
			return s.localClient, nil
		}
		return nil, local.ErrNotConfigured
	}
	if s.localOpened.IsZero() || time.Since(s.localOpened) > localTTL {
		c, err := s.openLocal()
		s.localOpened = time.Now()
		switch {
		case err == nil:
			if !c.Same(s.localClient) {
				s.localClient = c
			}
			s.localErr = nil
		case errors.Is(err, local.ErrNotConfigured):
			s.localClient, s.localErr = nil, err
		case s.localClient == nil:
			s.localErr = err
		} // otherwise the keychain is briefly unavailable: keep what works
	}
	if s.localClient == nil {
		if s.localErr == nil {
			return nil, local.ErrNotConfigured
		}
		return nil, s.localErr
	}
	return s.localClient, nil
}

// localDevice is the part of a Prusa Connect Local device record needed to
// address it.
type localDevice struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Model     string `json:"model"`
	Serial    string `json:"serial"`
	Connected bool   `json:"connected"`
}

// localDevices reads every printer the token may see, page by page.
func (s *Server) localDevices(ctx context.Context, lc *local.Client) ([]json.RawMessage, error) {
	var all []json.RawMessage
	for offset := 0; ; {
		var page struct {
			Items *[]json.RawMessage `json:"items"`
			Total int                `json:"total"`
		}
		q := url.Values{"offset": {strconv.Itoa(offset)}}
		if err := lc.Get(ctx, "/api/v1/devices", q, &page); err != nil {
			return nil, err
		}
		if page.Items == nil {
			return nil, missingLocal("GET", "/api/v1/devices", "items")
		}
		all = append(all, *page.Items...)
		offset += len(*page.Items)
		if len(*page.Items) == 0 || offset >= page.Total || offset >= 10*maxPage {
			return all, nil
		}
	}
}

// resolveLocal maps a name, serial or device id (or nothing, with a single
// printer) to a printer on the Prusa Connect Local server.
func (s *Server) resolveLocal(ctx context.Context, ref string) (*local.Client, localDevice, error) {
	lc, err := s.lcl()
	if err != nil {
		return nil, localDevice{}, err
	}
	raws, err := s.localDevices(ctx, lc)
	if err != nil {
		return nil, localDevice{}, err
	}
	devs := make([]localDevice, 0, len(raws))
	for _, r := range raws {
		var d localDevice
		if json.Unmarshal(r, &d) == nil && d.ID != "" {
			devs = append(devs, d)
		}
	}
	if len(devs) == 0 {
		return nil, localDevice{}, fmt.Errorf("%s at %s shows this token no printers", local.Service, lc.Config.URL)
	}
	ref = strings.TrimSpace(ref)
	if ref == "" {
		if len(devs) == 1 {
			return lc, devs[0], nil
		}
		return nil, localDevice{}, fmt.Errorf("%s has %d printers; pass printer as one of: %s", local.Service, len(devs), localNames(devs))
	}
	for _, d := range devs {
		if strings.EqualFold(d.ID, ref) || strings.EqualFold(d.Name, ref) || (d.Serial != "" && strings.EqualFold(d.Serial, ref)) {
			return lc, d, nil
		}
	}
	var partial []localDevice
	for _, d := range devs {
		if strings.Contains(strings.ToLower(d.Name), strings.ToLower(ref)) {
			partial = append(partial, d)
		}
	}
	if len(partial) == 1 {
		return lc, partial[0], nil
	}
	return nil, localDevice{}, fmt.Errorf("no printer on %s matches %q; printers: %s", local.Service, ref, localNames(devs))
}

func localNames(ds []localDevice) string {
	out := make([]string, len(ds))
	for i, d := range ds {
		out[i] = fmt.Sprintf("%q (%s)", d.Name, d.ID)
	}
	return strings.Join(out, ", ")
}

func missingLocal(method, path, field string) error {
	return fmt.Errorf("%s answered %s %s without %q; this version of prusactl may not match the server's", local.Service, method, path, field)
}

func devicePath(id string, rest ...string) string {
	p := "/api/v1/devices/" + local.PathEscape(id)
	for _, r := range rest {
		p += "/" + r
	}
	return p
}

// routeLocal is route for the tools that can also use Prusa Connect Local:
// the direct route when the printer answers, then Prusa Connect Local when it
// is paired, then Prusa Connect.
func (s *Server) routeLocal(ctx context.Context, ref printerRef) (target, error) {
	via := strings.ToLower(strings.TrimSpace(ref.Via))
	switch via {
	case "local":
		lc, d, err := s.resolveLocal(ctx, ref.Printer)
		if err != nil {
			return target{}, err
		}
		return target{local: &localTarget{client: lc, device: d}, name: d.Name}, nil
	case "direct", "connect":
		return s.route(ctx, ref)
	case "":
	default:
		return target{}, fmt.Errorf("via must be direct, local or connect (got %q)", ref.Via)
	}
	ref.Via = "direct"
	t, derr := s.route(ctx, ref)
	if derr == nil {
		return t, nil
	}
	if ctx.Err() != nil {
		return target{}, ctx.Err()
	}
	lc, d, lerr := s.resolveLocal(ctx, ref.Printer)
	if lerr == nil {
		t := target{local: &localTarget{client: lc, device: d}, name: d.Name}
		if !errors.Is(derr, link.ErrNotConfigured) {
			t.note = "used " + local.Service + " because " + derr.Error()
		}
		return t, nil
	}
	ref.Via = ""
	if errors.Is(lerr, local.ErrNotConfigured) {
		return s.route(ctx, ref) // exactly what the two original routes say
	}
	t, cerr := s.route(ctx, ref)
	if cerr == nil {
		return t, nil
	}
	return target{}, fmt.Errorf("%v; %s: %v", cerr, local.Service, lerr)
}

// localTarget is a printer on Prusa Connect Local.
type localTarget struct {
	client *local.Client
	device localDevice
}

// familyTarget picks the route for tools PrusaLink can't serve (commands,
// history, dialogs): Prusa Connect Local when it is paired, or via=local; else
// Prusa Connect.
func (s *Server) familyTarget(ctx context.Context, ref printerRef) (target, error) {
	via := strings.ToLower(strings.TrimSpace(ref.Via))
	switch via {
	case "local":
		lc, d, err := s.resolveLocal(ctx, ref.Printer)
		if err != nil {
			return target{}, err
		}
		return target{local: &localTarget{client: lc, device: d}, name: d.Name}, nil
	case "", "connect":
	case "direct":
		return target{}, errors.New("this only works through Prusa Connect Local or Prusa Connect, so via=direct isn't possible here; leave via out")
	default:
		return target{}, fmt.Errorf("via must be local or connect (got %q)", ref.Via)
	}
	var localErr error
	if via == "" {
		lc, d, err := s.resolveLocal(ctx, ref.Printer)
		switch {
		case err == nil:
			return target{local: &localTarget{client: lc, device: d}, name: d.Name}, nil
		case !errors.Is(err, local.ErrNotConfigured) && !s.session.SignedIn():
			return target{}, err
		case !errors.Is(err, local.ErrNotConfigured):
			localErr = err
		}
	}
	ref.Via = "connect"
	p, err := s.connectPrinter(ctx, ref)
	if err != nil {
		if via == "" && !s.session.SignedIn() {
			return target{}, fmt.Errorf("this needs Prusa Connect Local (%s) or Prusa Connect (%s)", hint.Local(), hint.Connect())
		}
		return target{}, err
	}
	t := target{name: p.Name, connect: p}
	if localErr != nil {
		t.note = localFallbackNote(localErr)
	}
	return t, nil
}

// localFallbackNote describes a Local-to-Connect fallback without echoing
// response bodies, problem text, tokens, or raw error strings.
func localFallbackNote(err error) string {
	var ae *local.APIError
	if errors.As(err, &ae) {
		if text := http.StatusText(ae.Status); text != "" {
			return fmt.Sprintf("used Prusa Connect because %s returned %d %s", local.Service, ae.Status, text)
		}
		return fmt.Sprintf("used Prusa Connect because %s returned HTTP %d", local.Service, ae.Status)
	}
	return "used Prusa Connect because " + local.Service + " failed"
}

// localDetail reads a device record.
func localDetail(ctx context.Context, lt *localTarget) (map[string]any, json.RawMessage, error) {
	var raw json.RawMessage
	if err := lt.client.Get(ctx, devicePath(lt.device.ID), nil, &raw); err != nil {
		return nil, nil, err
	}
	return decode(raw), raw, nil
}

// localState is the printer's state word as Prusa Connect Local reports it:
// the machine's own vocabulary (IDLE, PRINTING, FINISHED, ...), the same one
// PrusaLink uses. A printer that has left the server is OFFLINE.
func localState(d map[string]any) string {
	if c, ok := d["connected"].(bool); ok && !c {
		return "OFFLINE"
	}
	if st := str(d, "state", "/state"); st != "" {
		return strings.ToUpper(st)
	}
	if job, ok := d["job"].(map[string]any); ok {
		return strings.ToUpper(str(job, "state"))
	}
	return ""
}

// stateNum reads a value from the flat state tree, trying each key in turn.
func stateNum(d map[string]any, keys ...string) *float64 {
	for _, k := range keys {
		if v := num(d, "state", k); v != nil {
			return v
		}
	}
	return nil
}

// summarizeLocal reads a Prusa Connect Local device record.
func summarizeLocal(d map[string]any, now time.Time) *summary {
	s := &summary{State: localState(d)}
	s.Nozzle = temp(stateNum(d, "/tools/0/nozzle_temp", "/temperature/nozzle"), stateNum(d, "/tools/0/nozzle_target_temp", "/temperature/nozzle_target"))
	s.Bed = temp(stateNum(d, "/temperature/bed"), stateNum(d, "/temperature/bed_target"))
	s.Chamber = temp(stateNum(d, "/chamber/temp", "/temperature/chamber"), stateNum(d, "/chamber/target_temp", "/temperature/chamber_target"))
	job, _ := d["job"].(map[string]any)
	if len(job) == 0 {
		return s
	}
	b := &jobBrief{Progress: num(job, "progress")}
	if b.Name = str(job, "display_name"); b.Name == "" {
		b.Name = strings.TrimPrefix(str(job, "path"), "/")
	}
	timing := map[string]any{}
	if st, ok := d["state"].(map[string]any); ok {
		timing["time_printing"] = st["/job/time_printing"]
	}
	if ms := num(job, "time_remaining_ms"); ms != nil {
		timing["time_remaining"] = *ms / 1000
	}
	b.timing(timing, now)
	if b.Name != "" || b.Progress != nil || b.TimeRemaining != nil {
		s.Job = b
	}
	return s
}

// localCapability is one verb a printer accepts, as the capabilities read
// describes it.
type localCapability struct {
	Key       string           `json:"key"`
	Arguments []map[string]any `json:"arguments"`
}

const verbPrefix = "core.command."

// commandName is the name prusactl shows for a verb, in the style Prusa
// Connect uses: core.command.set_speed is SET_SPEED.
func commandName(verb string) string {
	return strings.ToUpper(strings.TrimPrefix(verb, verbPrefix))
}

// verbFor turns SET_SPEED, set_speed or core.command.set_speed into the verb.
func verbFor(command string) string {
	c := strings.TrimSpace(command)
	if strings.Contains(c, ".") {
		return c
	}
	return verbPrefix + strings.ToLower(c)
}

func localCapabilities(ctx context.Context, lt *localTarget) ([]localCapability, error) {
	var resp struct {
		Capabilities *[]localCapability `json:"capabilities"`
	}
	if err := lt.client.Get(ctx, devicePath(lt.device.ID, "capabilities"), nil, &resp); err != nil {
		return nil, err
	}
	if resp.Capabilities == nil {
		return nil, missingLocal("GET", devicePath("{device_id}", "capabilities"), "capabilities")
	}
	return *resp.Capabilities, nil
}

// localCommands lists the verbs a printer accepts in the shape
// list_supported_commands has on Prusa Connect, and says which of them this
// token may send.
func localCommands(ctx context.Context, lt *localTarget) ([]map[string]any, error) {
	caps, err := localCapabilities(ctx, lt)
	if err != nil {
		return nil, err
	}
	detail, _, err := localDetail(ctx, lt)
	if err != nil {
		return nil, err
	}
	allowed := map[string]bool{}
	if vs, ok := detail["verbs"].([]any); ok {
		for _, v := range vs {
			allowed[fmt.Sprint(v)] = true
		}
	}
	out := make([]map[string]any, 0, len(caps))
	for _, c := range caps {
		if !strings.HasPrefix(c.Key, verbPrefix) {
			continue // a feature, not a verb
		}
		args := make([]map[string]any, 0, len(c.Arguments))
		for _, a := range c.Arguments {
			arg := map[string]any{}
			for k, v := range a {
				if k != "key" {
					arg[k] = v
				}
			}
			args = append(args, arg)
		}
		out = append(out, map[string]any{"command": commandName(c.Key), "verb": c.Key, "args": args, "allowed": allowed[c.Key]})
	}
	sort.Slice(out, func(i, j int) bool { return fmt.Sprint(out[i]["command"]) < fmt.Sprint(out[j]["command"]) })
	return out, nil
}

// argText renders a command argument the way the API takes it: as text.
func argText(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case json.Number:
		return t.String()
	case bool:
		return strconv.FormatBool(t)
	case nil:
		return ""
	}
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}

// localCommandResult is what Prusa Connect Local made of one command.
type localCommandResult struct {
	Printer       string            `json:"printer"`
	Command       string            `json:"command"`
	Verb          string            `json:"verb"`
	Args          map[string]string `json:"args"`
	OK            bool              `json:"ok"`
	CommandID     string            `json:"command_id,omitempty"`
	Answer        string            `json:"answer,omitempty"`
	FaultCode     string            `json:"fault_code,omitempty"`
	MachineReason string            `json:"machine_reason,omitempty"`
	Ignored       []string          `json:"ignored,omitempty"`
}

// runLocalCommand sends one verb. The server checks it against the printer's
// capability set and the token's grants before the printer is reached; a
// verb it doesn't know is answered here with the list, as runCommand does.
func (s *Server) runLocalCommand(ctx context.Context, lt *localTarget, command string, kwargs map[string]any) (*localCommandResult, error) {
	verb := verbFor(command)
	caps, err := localCapabilities(ctx, lt)
	if err != nil {
		return nil, err
	}
	known := false
	var avail []string
	for _, c := range caps {
		if c.Key == verb {
			known = true
		}
		if strings.HasPrefix(c.Key, verbPrefix) {
			avail = append(avail, commandName(c.Key))
		}
	}
	if !known {
		sort.Strings(avail)
		return nil, fmt.Errorf("%s does not support %s; supported: %s", lt.device.Name, commandName(verb), strings.Join(avail, ", "))
	}
	args := map[string]string{}
	for k, v := range kwargs {
		args[k] = argText(v)
	}
	var resp struct {
		OK            bool     `json:"ok"`
		CommandID     string   `json:"command_id"`
		Answer        string   `json:"answer"`
		FaultCode     string   `json:"fault_code"`
		MachineReason string   `json:"machine_reason"`
		Ignored       []string `json:"ignored"`
	}
	if err := lt.client.Post(ctx, devicePath(lt.device.ID, "commands"), map[string]any{"verb": verb, "args": args}, &resp); err != nil {
		return nil, err
	}
	res := &localCommandResult{Printer: lt.device.Name, Command: commandName(verb), Verb: verb, Args: args, OK: resp.OK,
		CommandID: resp.CommandID, Answer: resp.Answer, FaultCode: resp.FaultCode, MachineReason: resp.MachineReason, Ignored: resp.Ignored}
	if !resp.OK {
		why := firstNonEmpty(resp.MachineReason, resp.FaultCode, resp.Answer, "no reason given")
		return res, fmt.Errorf("%s refused %s: %s", lt.device.Name, commandName(verb), why)
	}
	return res, nil
}

func firstNonEmpty(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}

// localSnapshot fetches a camera's latest frame from Prusa Connect Local.
func (s *Server) localSnapshot(ctx context.Context, lt *localTarget, cameraID string) (*mcp.CallToolResult, error) {
	var cams struct {
		Items *[]map[string]any `json:"items"`
	}
	if err := lt.client.Get(ctx, "/api/v1/cameras", url.Values{"device": {lt.device.ID}}, &cams); err != nil {
		return nil, err
	}
	if cams.Items == nil {
		return nil, missingLocal("GET", "/api/v1/cameras", "items")
	}
	if len(*cams.Items) == 0 {
		return nil, fmt.Errorf("%s has no camera on %s", lt.device.Name, local.Service)
	}
	cam := (*cams.Items)[0]
	if cameraID != "" {
		cam = nil
		for _, c := range *cams.Items {
			if fmt.Sprint(c["name"]) == cameraID {
				cam = c
			}
		}
		if cam == nil {
			return nil, fmt.Errorf("no camera %q on %s", cameraID, lt.device.Name)
		}
	}
	name := fmt.Sprint(cam["name"])
	resp, err := lt.client.Do(ctx, local.Request{Method: http.MethodGet, Path: "/api/v1/cameras/" + local.PathEscape(name) + "/snapshot",
		Header: http.Header{"Accept": {"image/jpeg"}}})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		return nil, fmt.Errorf("camera %q on %s is working but has no picture yet; try again in a moment", name, lt.device.Name)
	}
	img, mime, err := readImage(resp)
	if err != nil {
		return nil, err
	}
	note := fmt.Sprintf("Camera %q on %s, from %s.", name, lt.device.Name, local.Service)
	if lm, err := http.ParseTime(resp.Header.Get("Last-Modified")); err == nil {
		note += fmt.Sprintf(" Taken %s (%s ago).", lm.Local().Format(time.DateTime), time.Since(lm).Round(time.Second))
	}
	return imageResult(img, mime, note), nil
}

// localStatus is connection_status's Prusa Connect Local section.
func (s *Server) localStatus(ctx context.Context) map[string]any {
	out := map[string]any{"configured": false}
	lc, err := s.lcl()
	switch {
	case errors.Is(err, local.ErrNotConfigured):
		out["setup"] = "optional, for the camera, commands and history on a self-hosted server: " + hint.Local()
		return out
	case err != nil:
		out["error"] = err.Error()
		return out
	}
	out["configured"], out["url"] = true, lc.Config.URL
	if !lc.Config.ExpiresAt.IsZero() {
		out["token_expires"] = lc.Config.ExpiresAt.Format(time.RFC3339)
	}
	if len(lc.Config.Scopes) > 0 {
		out["scopes"] = lc.Config.Scopes
	}
	me, err := lc.WhoAmI(ctx)
	if err != nil {
		out["reachable"], out["error"] = false, err.Error()
		return out
	}
	out["reachable"], out["user"] = true, firstNonEmpty(me.Username, me.DisplayName, me.Principal)
	return out
}

// localPrinterList is list_printers' Prusa Connect Local section.
func (s *Server) localPrinterList(ctx context.Context) ([]map[string]any, error) {
	lc, err := s.lcl()
	if err != nil {
		return nil, err
	}
	raws, err := s.localDevices(ctx, lc)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, len(raws))
	for _, r := range raws {
		d := decode(r)
		if d == nil {
			continue
		}
		row := map[string]any{"summary": summarizeLocal(d, time.Now())}
		for _, k := range []string{"id", "name", "vendor", "model", "serial", "firmware", "connected", "departed", "issues", "job"} {
			if v, ok := d[k]; ok && v != nil {
				row[k] = v
			}
		}
		out = append(out, row)
	}
	return out, nil
}

// openLocalClient opens the saved pairing, naming this prusactl in requests.
func openLocalClient(version string) func() (*local.Client, error) {
	return func() (*local.Client, error) {
		c, err := local.Open()
		if err == nil {
			c.UserAgent = "prusactl/" + version
		}
		return c, err
	}
}

// localFilePath turns a path as the other routes spell it (/usb/part.bgcode)
// into the storage-prefixed form Prusa Connect Local takes (usb/part.bgcode).
func localFilePath(p string) string {
	return strings.TrimPrefix(strings.TrimSpace(p), "/")
}

// localFolder lists one folder of a printer's storage through Prusa Connect
// Local. The server answers at once from what it last read and reads the
// folder in the background, so an empty first answer says to ask again.
func localFolder(ctx context.Context, lt *localTarget, dir string, limit, offset int) (map[string]any, error) {
	var resp struct {
		Directory    map[string]any    `json:"directory"`
		Items        *[]map[string]any `json:"items"`
		Reading      bool              `json:"reading"`
		ReadingSince string            `json:"reading_since"`
		Stale        bool              `json:"stale"`
		Fault        map[string]any    `json:"fault"`
	}
	q := url.Values{}
	if d := localFilePath(dir); d != "" {
		q.Set("path", d)
	}
	if err := lt.client.Get(ctx, devicePath(lt.device.ID, "files"), q, &resp); err != nil {
		return nil, err
	}
	if resp.Items == nil {
		return nil, missingLocal("GET", devicePath("{device_id}", "files"), "items")
	}
	items := *resp.Items
	total := len(items)
	switch {
	case limit <= 0:
		limit = 50
	case limit > maxPage:
		limit = maxPage
	}
	if offset < 0 {
		offset = 0
	}
	if offset > total {
		offset = total
	}
	end := min(offset+limit, total)
	out := map[string]any{"path": dir, "items": items[offset:end], "total": total}
	if end < total {
		out["next_offset"] = end
	}
	if resp.Stale {
		out["stale"] = true
	}
	if resp.Fault != nil {
		out["fault"] = resp.Fault
	}
	if resp.Reading {
		out["note"] = "the server is reading this folder from the printer now; list it again in a moment for the full listing"
	}
	return out, nil
}
