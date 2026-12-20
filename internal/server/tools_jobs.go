package server

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/trevin-lee/prusactl/internal/local"
)

type listJobsInput struct {
	pagedRef          // default 10
	States   []string `json:"states,omitempty" jsonschema:"filter by job state, e.g. PRINTING, FIN_OK, FIN_ERROR, FIN_STOPPED (Prusa Connect only)"`
	Cursor   string   `json:"cursor,omitempty" jsonschema:"through Prusa Connect Local: the cursor the previous page returned, for the next page (it pages by cursor, not offset)"`
}

type jobInput struct {
	printerRef
	JobID int64  `json:"job_id,omitempty" jsonschema:"job id from list_jobs or get_printer's job_info (Prusa Connect)"`
	ID    string `json:"id,omitempty" jsonschema:"through Prusa Connect Local: the job's id from list_jobs, which is text"`
}

func (s *Server) addJobTools() {
	mcp.AddTool(s.mcp, &mcp.Tool{
		Name: "list_jobs",
		Description: "The printer's job history, newest first: what printed, when, for how long, and how it ended. " +
			"Through Prusa Connect Local the first page also has the print on the bed (current) and pages go by cursor.",
		Annotations: readOnly("Print history"),
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in listJobsInput) (*mcp.CallToolResult, any, error) {
		t, err := s.familyTarget(ctx, in.printerRef)
		if err != nil {
			return nil, nil, err
		}
		if t.local != nil {
			if in.Offset > 0 {
				return nil, nil, errors.New("Prusa Connect Local pages its history by cursor: pass the cursor the previous page returned, not an offset")
			}
			if len(in.States) > 0 {
				return nil, nil, errors.New("Prusa Connect Local can't filter its history by state; leave states out")
			}
			q := pageQuery(in.Limit, 0, 10)
			if in.Cursor != "" {
				q.Set("cursor", in.Cursor)
			}
			var hist json.RawMessage
			if err := t.local.client.Get(ctx, devicePath(t.local.device.ID, "jobs", "history"), q, &hist); err != nil {
				return nil, nil, err
			}
			out := map[string]any{"history": hist}
			if in.Cursor == "" {
				var now json.RawMessage
				if err := t.local.client.Get(ctx, devicePath(t.local.device.ID, "jobs"), nil, &now); err != nil {
					return nil, nil, err
				}
				out["current"] = now
			}
			return jsonResult(withVia(t, out))
		}
		p := t.connect
		if in.Cursor != "" {
			return nil, nil, errors.New("Prusa Connect pages jobs by offset, not cursor; leave cursor out")
		}
		q := pageQuery(in.Limit, in.Offset, 10)
		for _, st := range in.States {
			q.Add("state", strings.ToUpper(st))
		}
		var out json.RawMessage
		if err := s.connect.Get(ctx, printerPath(p.UUID, "jobs"), q, &out); err != nil {
			return nil, nil, err
		}
		return jsonResult(withNextOffset(out))
	})

	mcp.AddTool(s.mcp, &mcp.Tool{
		Name: "get_job",
		Description: "One print job in detail, including the objects on the plate that can be cancelled individually " +
			"(cancelable.objects; cancel one with send_command CANCEL_OBJECT and kwargs {\"object_id\": id}).",
		Annotations: readOnly("Get job"),
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in jobInput) (*mcp.CallToolResult, any, error) {
		t, err := s.familyTarget(ctx, in.printerRef)
		if err != nil {
			return nil, nil, err
		}
		if t.local != nil {
			id := strings.TrimSpace(in.ID)
			if id == "" {
				return nil, nil, errors.New("pass id: the job id list_jobs shows for Prusa Connect Local")
			}
			var out json.RawMessage
			if err := t.local.client.Get(ctx, "/api/v1/jobs/"+local.PathEscape(id), nil, &out); err != nil {
				return nil, nil, err
			}
			return jsonResult(withVia(t, map[string]any{"job": out,
				"note": "objects lists what is on the plate; cancel one with send_command CANCEL_OBJECT and kwargs {\"id\": its id}"}))
		}
		p := t.connect
		if in.JobID == 0 {
			return nil, nil, errors.New("pass job_id: the numeric job id list_jobs shows for Prusa Connect")
		}
		var out json.RawMessage
		if err := s.connect.Get(ctx, printerPath(p.UUID, "jobs", strconv.FormatInt(in.JobID, 10)), nil, &out); err != nil {
			return nil, nil, err
		}
		return jsonResult(out)
	})
}
