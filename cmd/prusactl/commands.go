package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Every command here is a thin wrapper over the MCP tool of the same purpose,
// so the CLI and an agent can do exactly the same things.

func action(name string, pos []string, allowed ...string) (string, []string, error) {
	if len(pos) == 0 {
		return allowed[0], nil, nil
	}
	got := strings.ToLower(pos[0])
	for _, a := range allowed {
		if got == a {
			return a, pos[1:], nil
		}
	}
	return "", nil, fmt.Errorf("%s: unknown action %q; use one of: %s", name, pos[0], strings.Join(allowed, ", "))
}

// --- printers and status ---------------------------------------------------------

func printersCmd(ctx context.Context, o options, pos []string) error {
	if err := noArgs("printers", pos); err != nil {
		return err
	}
	return runTool(ctx, "list_printers", map[string]any{}, o.on("json"), func(raw json.RawMessage) error {
		m := decodeMap(raw)
		// One printer can appear on both routes, under the name each route
		// knows it by, so each row says which route it came from.
		type row struct {
			route string
			p     map[string]any
		}
		var list []row
		for _, p := range rows(m, "connect") {
			list = append(list, row{"connect", p})
		}
		for _, p := range rows(m, "local") {
			if sum, ok := p["summary"].(map[string]any); ok && field(p, "connect_state") == "" {
				p["connect_state"] = field(sum, "state")
			}
			list = append(list, row{"local", p})
		}
		// The direct route reaches one printer, so it answers with that one
		// rather than a list of them.
		if one, ok := m["direct"].(map[string]any); ok && len(one) > 0 {
			list = append(list, row{"direct", one})
		}
		if len(list) == 0 {
			fmt.Println("No printers. Run `prusactl setup` for the one on your network, `prusactl local pair` for a Prusa Connect Local server, or `prusactl login` for a Prusa Connect account.")
			return nil
		}
		fmt.Printf("%-24s %-8s %s\n", "NAME", "ROUTE", "STATE / ADDRESS")
		for _, r := range list {
			name := field(r.p, "name")
			if name == "" {
				name = field(r.p, "hostname")
			}
			where := field(r.p, "connect_state")
			if where == "" {
				where = field(r.p, "host")
			}
			fmt.Printf("%-24s %-8s %s\n", name, r.route, where)
		}
		return nil
	})
}

func telemetryCmd(ctx context.Context, o options, pos []string) error {
	if err := noArgs("telemetry", pos); err != nil {
		return err
	}
	args := printerArgs(o)
	if v, ok, err := intFlag(o, "minutes"); err != nil {
		return err
	} else if ok {
		args["minutes"] = v
	}
	// Connect answers with a sample per field per time bucket, most of them
	// empty. The table is what a person wants from that: where each reading
	// ended up, and how far it ranged.
	return runTool(ctx, "get_telemetry", args, o.on("json"), func(raw json.RawMessage) error {
		m := decodeMap(raw)
		series, _ := m["data_series"].(map[string]any)
		if len(series) == 0 {
			fmt.Println("No telemetry was recorded.")
			return nil
		}
		names := make([]string, 0, len(series))
		for k := range series {
			names = append(names, k)
		}
		sort.Strings(names)
		fmt.Printf("%-20s %10s %10s %10s\n", "READING", "LATEST", "LOW", "HIGH")
		for _, k := range names {
			vals := numbers(series[k])
			if len(vals) == 0 {
				fmt.Printf("%-20s %10s\n", k, "-")
				continue
			}
			low, high := vals[0], vals[0]
			for _, v := range vals {
				low, high = min(low, v), max(high, v)
			}
			fmt.Printf("%-20s %10.1f %10.1f %10.1f\n", k, vals[len(vals)-1], low, high)
		}
		if p, ok := m["pager"].(map[string]any); ok {
			fmt.Printf("\n%s to %s, a sample every %ss.\n",
				stamp(field(p, "from")), stamp(field(p, "to")), field(p, "granularity"))
		}
		return nil
	})
}

func eventsCmd(ctx context.Context, o options, pos []string) error {
	if err := noArgs("events", pos); err != nil {
		return err
	}
	args, err := pageArgs(o, printerArgs(o))
	if err != nil {
		return err
	}
	return runTool(ctx, "list_events", args, o.on("json"), func(raw json.RawMessage) error {
		list := rows(decodeMap(raw), "events")
		if len(list) == 0 {
			fmt.Println("No events.")
			return nil
		}
		for _, e := range list {
			fmt.Printf("%-20s %-18s %s\n", stamp(field(e, "created")), field(e, "event"), field(e, "command"))
		}
		return nil
	})
}

func transfersCmd(ctx context.Context, o options, pos []string) error {
	if err := noArgs("transfers", pos); err != nil {
		return err
	}
	return runTool(ctx, "get_transfers", printerArgs(o), o.on("json"), func(raw json.RawMessage) error {
		m := decodeMap(raw)
		t, _ := m["transfer"].(map[string]any)
		if len(t) == 0 {
			fmt.Println("Nothing is being transferred.")
			return nil
		}
		name := field(t, "name")
		if name == "" {
			name = field(t, "path")
		}
		fmt.Println(name)
		// Each route reports its own subset: the printer says what kind of
		// transfer and how long is left, Connect says what state it is in.
		var parts []string
		for _, key := range []string{"state", "type"} {
			if v := field(t, key); v != "" {
				parts = append(parts, v)
			}
		}
		if p := field(t, "progress"); p != "" {
			if f, err := strconv.ParseFloat(p, 64); err == nil {
				parts = append(parts, fmt.Sprintf("%.0f%%", f))
			}
		}
		if sz := field(t, "size"); sz != "" {
			parts = append(parts, sz+" bytes")
		}
		if r := field(t, "time_remaining"); r != "" {
			if f, err := strconv.ParseFloat(r, 64); err == nil {
				parts = append(parts, (time.Duration(f)*time.Second).String()+" left")
			}
		}
		if len(parts) == 0 {
			parts = append(parts, "in progress")
		}
		fmt.Printf("  %s\n", strings.Join(parts, ", "))
		return nil
	})
}

// --- printing --------------------------------------------------------------------

// plateClear settles the "is the plate empty?" question the tools require after
// a finished or stopped print. An agent passes a flag; a person is asked, by
// withPlateConfirm, once the tool says the question applies.
func plateClear(o options) map[string]any {
	args := printerArgs(o)
	if o.on("plate-clear") {
		args["plate_clear"] = true
	}
	return args
}

func withPlateConfirm(ctx context.Context, o options, name string, args map[string]any, render func(json.RawMessage) error) error {
	err := runTool(ctx, name, args, o.on("json"), render)
	if !needsPlateAnswer(err) {
		return err
	}
	// The printer is FINISHED or STOPPED: the last part may still be there.
	ok, cerr := confirm("The last print may still be on the plate. Is the plate clear?")
	if cerr != nil {
		return cerr
	}
	if !ok {
		return errors.New("stopped: clear the plate, then run this again")
	}
	args["plate_clear"] = true
	return runTool(ctx, name, args, o.on("json"), render)
}

// needsPlateAnswer reports whether a tool refused because nobody has confirmed
// the plate is empty. It reads the tool's own words, so nothing may reword the
// error before this has seen it.
func needsPlateAnswer(err error) bool {
	return err != nil && strings.Contains(err.Error(), "plate_clear")
}

// started reports what a job-starting tool did, whichever route ran it. A file
// that reached the printer without printing is the interesting case: the
// printer may be waiting on a question, and saying "Printing" then would be a
// lie the user only discovers at the machine.
func started(raw json.RawMessage) error {
	m := decodeMap(raw)
	what := field(m, "started")
	if what == "" {
		what = field(m, "uploaded")
	}
	if what == "" {
		return printJSON(raw)
	}
	if field(m, "printing") == "true" {
		fmt.Printf("Printing %s.\n", what)
	} else {
		fmt.Printf("Sent %s to the printer; it isn't printing yet.\n", what)
	}
	if st := field(m, "printer_state"); st != "" {
		fmt.Printf("The printer is %s.\n", st)
	}
	if note := field(m, "note"); note != "" {
		fmt.Println(note)
	}
	return nil
}

func printCmd(ctx context.Context, o options, pos []string) error {
	if len(pos) != 1 {
		return errors.New("print: usage: prusactl print FILE (a sliced .bgcode or .gcode on this computer)")
	}
	path, err := filepath.Abs(pos[0])
	if err != nil {
		return err
	}
	args := plateClear(o)
	args["local_path"] = path
	args["then"] = "print"
	if d := o.str("destination"); d != "" {
		args["destination"] = d
	}
	if o.on("overwrite") {
		args["overwrite"] = true
	}
	return withPlateConfirm(ctx, o, "upload_file", args, started)
}

func startCmd(ctx context.Context, o options, pos []string) error {
	if len(pos) != 1 {
		return errors.New("start: usage: prusactl start PATH (a file already on the printer, e.g. /usb/part.bgcode)")
	}
	args := plateClear(o)
	args["path"] = pos[0]
	return withPlateConfirm(ctx, o, "start_print", args, started)
}

func controlCmd(act string) func(context.Context, options, []string) error {
	return func(ctx context.Context, o options, pos []string) error {
		if err := noArgs(act, pos); err != nil {
			return err
		}
		args := printerArgs(o)
		args["action"] = act
		return runTool(ctx, "control_print", args, o.on("json"), func(raw json.RawMessage) error {
			m := decodeMap(raw)
			line := act
			if before := field(m, "state_before"); before != "" {
				line += fmt.Sprintf(" (it was %s)", before)
			}
			who := field(m, "printer")
			if who == "" {
				who = "The printer"
			}
			fmt.Printf("%s: %s\n", who, line)
			return nil
		})
	}
}

func gcodeCmd(ctx context.Context, o options, pos []string) error {
	if len(pos) == 0 {
		return errors.New(`gcode: usage: prusactl gcode "G28" ["M104 S215" ...]`)
	}
	args := plateClear(o)
	args["gcode"] = strings.Join(pos, "\n")
	return withPlateConfirm(ctx, o, "run_gcode", args, func(raw json.RawMessage) error {
		m := decodeMap(raw)
		fmt.Printf("Sent %s line(s) of G-code to the printer as %s.\n", field(m, "lines"), field(m, "started"))
		fmt.Println("It runs as a one-off job; the printer is busy until it ends.")
		return nil
	})
}

func dialogCmd(ctx context.Context, o options, pos []string) error {
	if len(pos) != 1 {
		return errors.New(`dialog: usage: prusactl dialog BUTTON; "prusactl printers --json" lists the buttons under dialog_info`)
	}
	args := printerArgs(o)
	args["button"] = pos[0]
	return runTool(ctx, "respond_to_dialog", args, o.on("json"), func(raw json.RawMessage) error {
		m := decodeMap(raw)
		button := field(m, "pressed")
		if button == "" {
			button = pos[0]
		}
		fmt.Printf("Pressed %q on the printer's screen.\n", button)
		return nil
	})
}

// --- files on the printer ----------------------------------------------------------

func filesCmd(ctx context.Context, o options, pos []string) error {
	act, rest, err := action("files", pos, "ls", "get", "put", "rm")
	if err != nil {
		return err
	}
	switch act {
	case "ls":
		if err := notForAction(o, "files", act, "destination", "overwrite"); err != nil {
			return err
		}
		args, err := pageArgs(o, printerArgs(o))
		if err != nil {
			return err
		}
		if err := atMost("files ls", rest, 1, "prusactl files ls [PATH]"); err != nil {
			return err
		}
		if len(rest) > 0 {
			args["path"] = rest[0]
		}
		return runTool(ctx, "list_printer_files", args, o.on("json"), func(raw json.RawMessage) error {
			m := decodeMap(raw)
			files, _ := m["files"].(map[string]any)
			if files == nil {
				return printJSON(raw)
			}
			if storages := rows(files, "storages"); len(storages) > 0 {
				fmt.Printf("%-12s %-22s %s\n", "STORAGE", "TYPE", "PATH")
				for _, st := range storages {
					kind := field(st, "type")
					if field(st, "read_only") == "true" {
						kind += " (read-only)"
					}
					// Only the printer says whether a storage is there; a
					// missing field isn't a storage that's missing.
					if field(st, "available") == "false" {
						kind += " (not available)"
					}
					where := field(st, "path")
					if where == "" {
						where = field(st, "mountpoint") // what Connect calls it
					}
					fmt.Printf("%-12s %-22s %s\n", field(st, "name"), kind, where)
				}
				return nil
			}
			entries := rows(files, "entries")
			if len(entries) == 0 {
				fmt.Println("The folder is empty.")
				return nil
			}
			for _, e := range entries {
				size := field(e, "size")
				if size == "" {
					size = "-"
				}
				fmt.Printf("%-12s %10s  %s\n", field(e, "type"), size, field(e, "path"))
			}
			if n := field(files, "next_offset"); n != "" {
				fmt.Printf("\n%d of %s shown; next page: --offset %s\n", len(rows(files, "entries")), field(files, "total"), n)
			}
			return nil
		})
	case "get":
		if err := notForAction(o, "files", act, "limit", "offset", "destination"); err != nil {
			return err
		}
		if len(rest) == 0 || len(rest) > 2 {
			return errors.New("files get: usage: prusactl files get PATH [DEST]")
		}
		dest := "."
		if len(rest) == 2 {
			dest = rest[1]
		}
		// A trailing slash says "into this folder", and filepath.Abs drops it:
		// without this, `files get X out/` quietly wrote a file named "out".
		if strings.HasSuffix(dest, string(os.PathSeparator)) || strings.HasSuffix(dest, "/") {
			if st, err := os.Stat(dest); err != nil || !st.IsDir() {
				return fmt.Errorf("files get: %s is not a folder; make it first, or name the file to write", dest)
			}
		}
		local, err := filepath.Abs(dest) // the tool takes an absolute path
		if err != nil {
			return err
		}
		args := printerArgs(o)
		args["path"], args["local_path"] = rest[0], local
		if o.on("overwrite") {
			args["overwrite"] = true
		}
		return runTool(ctx, "download_printer_file", args, o.on("json"), func(raw json.RawMessage) error {
			m := decodeMap(raw)
			fmt.Printf("Saved %s (%s bytes).\n", field(m, "saved"), field(m, "bytes"))
			return nil
		})
	case "put":
		if err := notForAction(o, "files", act, "limit", "offset"); err != nil {
			return err
		}
		if len(rest) != 1 {
			return errors.New("files put: usage: prusactl files put FILE")
		}
		path, err := filepath.Abs(rest[0])
		if err != nil {
			return err
		}
		args := printerArgs(o)
		args["local_path"], args["then"] = path, "none"
		if d := o.str("destination"); d != "" {
			args["destination"] = d
		}
		if o.on("overwrite") {
			args["overwrite"] = true
		}
		return runTool(ctx, "upload_file", args, o.on("json"), func(raw json.RawMessage) error {
			m := decodeMap(raw)
			fmt.Printf("Uploaded %s to %s.\n", filepath.Base(path), field(m, "uploaded"))
			if h := field(m, "hash"); h != "" {
				fmt.Printf("Prusa Connect storage hash: %s\n", h)
			}
			return nil
		})
	default: // rm
		if err := notForAction(o, "files", "rm", "limit", "offset", "destination", "overwrite"); err != nil {
			return err
		}
		if len(rest) == 0 {
			return errors.New("files rm: usage: prusactl files rm PATH [PATH...]")
		}
		args := printerArgs(o)
		args["paths"] = rest
		return runTool(ctx, "delete_printer_files", args, o.on("json"), func(raw json.RawMessage) error {
			fmt.Printf("Deleted %s.\n", strings.Join(rest, ", "))
			return nil
		})
	}
}

// --- files in Prusa Connect ---------------------------------------------------------

func cloudCmd(ctx context.Context, o options, pos []string) error {
	act, rest, err := action("cloud", pos, "ls", "rm")
	if err != nil {
		return err
	}
	if act == "rm" {
		if err := notForAction(o, "cloud", act, "limit", "offset"); err != nil {
			return err
		}
		if len(rest) == 0 {
			return errors.New("cloud rm: usage: prusactl cloud rm HASH [HASH...]")
		}
		args := map[string]any{"hashes": rest}
		if p := o.str("printer"); p != "" {
			args["printer"] = p
		}
		if t := o.str("team"); t != "" {
			if v, err := strconv.ParseInt(t, 10, 64); err == nil {
				args["team_id"] = v
			} else {
				return fmt.Errorf("cloud: --team takes a number (got %q)", t)
			}
		}
		return runTool(ctx, "delete_connect_files", args, o.on("json"), func(raw json.RawMessage) error {
			// Connect answers 204 whether or not the hash was there, so this
			// says what was asked, not what existed.
			fmt.Printf("Asked Prusa Connect to delete %d file(s) from its storage.\n", len(rest))
			return nil
		})
	}
	args := map[string]any{}
	if p := o.str("printer"); p != "" {
		args["printer"] = p
	}
	if t := o.str("team"); t != "" {
		if v, err := strconv.ParseInt(t, 10, 64); err == nil {
			args["team_id"] = v
		} else {
			return fmt.Errorf("cloud: --team takes a number (got %q)", t)
		}
	}
	paged, err := pageArgs(o, args)
	if err != nil {
		return err
	}
	return runTool(ctx, "list_connect_files", paged, o.on("json"), func(raw json.RawMessage) error {
		list := rows(decodeMap(raw), "files")
		if len(list) == 0 {
			fmt.Println("Prusa Connect's storage is empty.")
			return nil
		}
		fmt.Printf("%-44s %10s  %s\n", "HASH", "SIZE", "NAME")
		for _, f := range list {
			name := field(f, "display_name")
			if name == "" {
				name = field(f, "name")
			}
			fmt.Printf("%-44s %10s  %s\n", field(f, "hash"), field(f, "size"), name)
		}
		return nil
	})
}

// --- the print queue -----------------------------------------------------------------

func queueCmd(ctx context.Context, o options, pos []string) error {
	act, rest, err := action("queue", pos, "ls", "add", "rm")
	if err != nil {
		return err
	}
	switch act {
	case "ls":
		if err := notForAction(o, "queue", act, "hash", "position"); err != nil {
			return err
		}
		args, err := pageArgs(o, printerArgs(o))
		if err != nil {
			return err
		}
		return runTool(ctx, "get_queue", args, o.on("json"), func(raw json.RawMessage) error {
			m := decodeMap(raw)
			q, _ := m["queue"].(map[string]any)
			if q == nil {
				return printJSON(raw)
			}
			jobs := rows(q, "planned_jobs")
			if len(jobs) == 0 {
				jobs = rows(q, "queue")
			}
			if len(jobs) == 0 {
				fmt.Println("The queue is empty.")
				return nil
			}
			fmt.Printf("%-10s %-12s %s\n", "QUEUE ID", "STATE", "FILE")
			for _, j := range jobs {
				name := field(j, "file", "display_name")
				if name == "" {
					name = field(j, "path")
				}
				fmt.Printf("%-10s %-12s %s\n", field(j, "id"), field(j, "state"), name)
			}
			return nil
		})
	case "add":
		if len(rest) != 1 {
			return errors.New("queue add: usage: prusactl queue add PATH-ON-PRINTER | --hash HASH")
		}
		args := printerArgs(o)
		if o.on("hash") {
			args["hash"] = rest[0]
		} else {
			args["path"] = rest[0]
		}
		if v, ok, err := intFlag(o, "position"); err != nil {
			return err
		} else if ok {
			args["position"] = v
		}
		return runTool(ctx, "add_to_queue", args, o.on("json"), func(raw json.RawMessage) error {
			m := decodeMap(raw)
			q, _ := m["queued"].(map[string]any)
			name := field(q, "file", "display_name")
			if name == "" {
				name = field(q, "file", "name")
			}
			// "job" means three different things here: a queue entry, an entry
			// in the print history, and the job the printer is running. Each
			// id only works where it came from, so say which one this is.
			fmt.Printf("Queued %s (%s). Queue id %s: `prusactl queue rm %s` takes it back out.\n",
				name, field(q, "state"), field(q, "id"), field(q, "id"))
			return nil
		})
	default: // rm
		if len(rest) != 1 {
			return errors.New("queue rm: usage: prusactl queue rm JOB-ID")
		}
		id, err := strconv.ParseInt(rest[0], 10, 64)
		if err != nil {
			return fmt.Errorf("queue rm: %q is not a job id", rest[0])
		}
		args := printerArgs(o)
		args["job_id"] = id
		return runTool(ctx, "remove_from_queue", args, o.on("json"), func(raw json.RawMessage) error {
			fmt.Printf("Removed queue id %d from the queue.\n", id)
			return nil
		})
	}
}

// --- job history ----------------------------------------------------------------------

func jobsCmd(ctx context.Context, o options, pos []string) error {
	if err := atMost("jobs", pos, 1, "prusactl jobs [JOB-ID]"); err != nil {
		return err
	}
	if len(pos) == 1 {
		args, err := jobArgs(o, pos[0])
		if err != nil {
			return err
		}
		return runTool(ctx, "get_job", args, o.on("json"), func(raw json.RawMessage) error {
			renderJob(os.Stdout, decodeMap(raw))
			return nil
		})
	}
	args, err := jobsListArgs(o)
	if err != nil {
		return err
	}
	return runTool(ctx, "list_jobs", args, o.on("json"), func(raw json.RawMessage) error {
		renderJobs(os.Stdout, decodeMap(raw))
		return nil
	})
}

func jobArgs(o options, rawID string) (map[string]any, error) {
	for _, f := range []string{"cursor", "limit", "offset", "state"} {
		if o.given(f) {
			return nil, fmt.Errorf("jobs: --%s only applies when listing jobs", f)
		}
	}
	args := printerArgs(o)
	via := strings.ToLower(strings.TrimSpace(o.str("via")))
	rawID = strings.TrimSpace(rawID)
	if rawID == "" {
		return nil, errors.New("jobs: job id cannot be empty")
	}
	switch via {
	case "local":
		args["id"] = rawID
	case "connect":
		id, err := strconv.ParseInt(rawID, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("jobs: %q is not a job id", rawID)
		}
		args["job_id"] = id
	default:
		args["id"] = rawID
		if id, err := strconv.ParseInt(rawID, 10, 64); err == nil {
			args["job_id"] = id
		}
	}
	return args, nil
}

func jobsListArgs(o options) (map[string]any, error) {
	args, err := pageArgs(o, printerArgs(o))
	if err != nil {
		return nil, err
	}
	if c := o.str("cursor"); c != "" {
		args["cursor"] = c
	}
	if st := o.str("state"); st != "" {
		args["states"] = strings.Split(st, ",")
	}
	return args, nil
}

func jobName(job map[string]any) string {
	for _, name := range []string{field(job, "file", "display_name"), field(job, "file", "name"), field(job, "display_name"), field(job, "path")} {
		if name != "" {
			return name
		}
	}
	return ""
}

func jobTime(job map[string]any, primaryKey, fallbackKey string) string {
	if value := field(job, primaryKey); value != "" {
		return stamp(value)
	}
	return stamp(field(job, fallbackKey))
}

// jobsList reads rows from Connect's jobs list or Connect Local's flattened
// current job and history.items page, plus the next-page flag hint when present.
func jobsList(response map[string]any) ([]map[string]any, string) {
	if field(response, "via") == "local" {
		var list []map[string]any
		if current, ok := response["current"].(map[string]any); ok && len(current) > 0 {
			list = append(list, current)
		}
		history, _ := response["history"].(map[string]any)
		if cursor := field(history, "cursor"); cursor != "" {
			return append(list, rows(history, "items")...), "--cursor=" + cursor
		}
		return append(list, rows(history, "items")...), ""
	}
	var next string
	if n := field(response, "next_offset"); n != "" {
		next = "--offset " + n
	}
	return rows(response, "jobs"), next
}

func renderJobs(w io.Writer, response map[string]any) {
	list, next := jobsList(response)
	if len(list) == 0 {
		fmt.Fprintln(w, "No jobs.")
	} else {
		idWidth := 8
		for _, job := range list {
			idWidth = max(idWidth, len(field(job, "id")))
		}
		fmt.Fprintf(w, "%-*s %-12s %-20s %s\n", idWidth, "ID", "STATE", "STARTED", "FILE")
		for _, job := range list {
			name := jobName(job)
			if name == "" {
				name = "-" // Connect kept no file for this one
			}
			fmt.Fprintf(w, "%-*s %-12s %-20s %s\n", idWidth, field(job, "id"), field(job, "state"), jobTime(job, "start", "started"), name)
		}
	}
	if next != "" {
		fmt.Fprintf(w, "\nnext page: %s\n", next)
	}
	if note := field(response, "note"); note != "" {
		fmt.Fprintf(w, "\n%s\n", note)
	}
}

func renderJob(w io.Writer, response map[string]any) {
	job := response
	if field(response, "via") == "local" {
		if localJob, ok := response["job"].(map[string]any); ok {
			job = localJob
		}
	}
	name := jobName(job)
	if name == "" {
		name = "-"
	}
	fmt.Fprintf(w, "%s\n", name)
	fmt.Fprintf(w, "  job %s, %s\n", field(job, "id"), field(job, "state"))
	if st := jobTime(job, "start", "started"); st != "" {
		fmt.Fprintf(w, "  started %s\n", st)
	}
	if en := jobTime(job, "end", "ended"); en != "" {
		fmt.Fprintf(w, "  ended   %s\n", en)
	}
	if h := field(job, "print_height"); h != "" {
		fmt.Fprintf(w, "  printed %s mm tall\n", h)
	}
}

// --- firmware commands -------------------------------------------------------------------

func cmdCmd(ctx context.Context, o options, pos []string) error {
	act, rest, err := action("cmd", pos, "ls", "send", "status")
	if err != nil {
		return err
	}
	switch act {
	case "ls":
		if err := notForAction(o, "cmd", act, "async", "timeout", "plate-clear"); err != nil {
			return err
		}
		args := printerArgs(o)
		if o.on("now") {
			args["executable_now"] = true
		}
		return runTool(ctx, "list_supported_commands", args, o.on("json"), func(raw json.RawMessage) error {
			seen := map[string]bool{}
			for _, c := range rows(decodeMap(raw), "commands") {
				name := field(c, "command")
				if seen[name] { // Connect lists some commands twice
					continue
				}
				seen[name] = true
				fmt.Printf("%-28s %s\n", name, field(c, "description"))
				for _, a := range rows(c, "args") {
					req := ""
					if field(a, "required") == "true" {
						req = " (required)"
					}
					fmt.Printf("%-28s   %s: %s%s\n", "", field(a, "name"), field(a, "type"), req)
				}
			}
			return nil
		})
	case "status":
		if err := notForAction(o, "cmd", act, "async", "timeout", "now", "plate-clear"); err != nil {
			return err
		}
		if len(rest) != 1 {
			return errors.New("cmd status: usage: prusactl cmd status COMMAND-ID")
		}
		args := printerArgs(o)
		// Prusa Connect numbers its commands; Prusa Connect Local names them
		// with text.
		if id, err := strconv.ParseInt(rest[0], 10, 64); err == nil {
			args["command_id"] = id
		} else {
			args["id"] = rest[0]
		}
		return runTool(ctx, "get_command", args, o.on("json"), func(raw json.RawMessage) error {
			m := decodeMap(raw)
			fmt.Printf("%s %s is %s\n", field(m, "command_id"), field(m, "command"), field(m, "state"))
			for _, e := range rows(m, "events") {
				fmt.Printf("  %-20s %s %s\n", stamp(field(e, "created")), field(e, "event"), field(e, "reason"))
			}
			return nil
		})
	default: // send
		if err := notForAction(o, "cmd", "send", "now"); err != nil {
			return err
		}
		if len(rest) == 0 {
			return errors.New(`cmd send: usage: prusactl cmd send NAME [key=value ...], e.g. cmd send SET_NOZZLE_TEMPERATURE nozzle_temperature=215; "prusactl cmd ls" names the arguments each command takes`)
		}
		args := plateClear(o)
		args["command"] = rest[0]
		if kw := parseKwargs(rest[1:]); len(kw) > 0 {
			args["kwargs"] = kw
		}
		if o.on("async") {
			if o.given("timeout") {
				return errors.New("cmd send: --timeout is how long to wait, so it can't be used with --async")
			}
			args["async"] = true
		}
		if t := o.str("timeout"); t != "" {
			v, err := strconv.Atoi(t)
			if err != nil {
				return fmt.Errorf("cmd send: --timeout takes seconds (got %q)", t)
			}
			args["timeout_seconds"] = v
		}
		return withPlateConfirm(ctx, o, "send_command", args, func(raw json.RawMessage) error {
			m := decodeMap(raw)
			state := field(m, "state")
			if state == "" {
				state = "sent"
			}
			fmt.Printf("%s is %s", field(m, "command"), state)
			if id := field(m, "command_id"); id != "" {
				fmt.Printf(" (command %s; `prusactl cmd status %s` follows it)", id, id)
			}
			fmt.Println()
			return nil
		})
	}
}

// parseKwargs turns key=value arguments into typed command arguments.
func parseKwargs(pairs []string) map[string]any {
	out := map[string]any{}
	for _, p := range pairs {
		k, v, ok := strings.Cut(p, "=")
		if !ok {
			continue
		}
		switch {
		case v == "true":
			out[k] = true
		case v == "false":
			out[k] = false
		default:
			if f, err := strconv.ParseFloat(v, 64); err == nil {
				out[k] = f
			} else {
				out[k] = v
			}
		}
	}
	return out
}

// --- camera -------------------------------------------------------------------------------

func cameraCmd(ctx context.Context, o options, pos []string) error {
	if err := atMost("camera", pos, 1, "prusactl camera [FILE]"); err != nil {
		return err
	}
	tc, err := openTools(ctx)
	if err != nil {
		return err
	}
	defer tc.close()
	args := printerArgs(o)
	if id := o.str("camera"); id != "" {
		args["camera_id"] = id
	}
	img, mime, note, err := tc.image(ctx, "get_camera_snapshot", args)
	if err != nil {
		return err
	}
	dest := ""
	if len(pos) == 1 {
		dest = pos[0]
	}
	if dest == "" && !stdoutIsFile() {
		ext := ".jpg"
		if strings.Contains(mime, "png") {
			ext = ".png"
		}
		dest = "snapshot" + ext
	}
	if dest == "" {
		if o.on("json") {
			return errors.New("camera: --json describes where the picture was saved, so name a file to write it to")
		}
		_, err := os.Stdout.Write(img)
		return err
	}
	if err := os.WriteFile(dest, img, 0o644); err != nil {
		return err
	}
	if o.on("json") {
		return printJSON(mustJSON(map[string]any{"saved": dest, "bytes": len(img), "mime_type": mime, "camera": note}))
	}
	fmt.Printf("Saved %s (%d bytes). %s\n", dest, len(img), note)
	return nil
}
