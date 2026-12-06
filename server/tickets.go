package server

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/cilliers57/fixpoint/db"
)

const maxTicketRequestBytes = 16 << 10

// TicketDTO is the wire format for a ticket. db.Ticket itself uses int64 ids
// and time.Time, which is the right shape for Go/SQL code but not for JSON
// sent to the browser — see server/dto.go's i64s/rfc3339 helpers and
// FindingDTO, which this mirrors exactly (ids as JSON strings so a large
// int64 never loses precision in JS's float64, explicit RFC3339 timestamps).
type TicketDTO struct {
	ID                string          `json:"id"`
	SourceType        string          `json:"source_type"`
	FindingID         string          `json:"finding_id,omitempty"`
	ExternalFindingID string          `json:"external_finding_id,omitempty"`
	Title             string          `json:"title"`
	Severity          string          `json:"severity"`
	Status            string          `json:"status"`
	Assignee          string          `json:"assignee"`
	EvidenceVersion   int             `json:"evidence_version"`
	ReportVersion     int             `json:"report_version"`
	Notes             string          `json:"notes,omitempty"`
	VulnClass         string          `json:"vuln_class,omitempty"`
	Metadata          json.RawMessage `json:"metadata,omitempty"`
	CreatedAt         string          `json:"created_at"`
	UpdatedAt         string          `json:"updated_at"`
}

func ticketDTO(t *db.Ticket) TicketDTO {
	dto := TicketDTO{
		ID:              i64s(t.ID),
		SourceType:      t.SourceType,
		Title:           t.Title,
		Severity:        t.Severity,
		Status:          t.Status,
		Assignee:        t.Assignee,
		EvidenceVersion: t.EvidenceVersion,
		ReportVersion:   t.ReportVersion,
		Notes:           t.Notes,
		VulnClass:       t.VulnClass,
		CreatedAt:       rfc3339(t.CreatedAt),
		UpdatedAt:       rfc3339(t.UpdatedAt),
	}
	// "{}" (RecordExternalFinding/CreateTicketForExternalFinding's own default
	// for "nothing recorded") and a pentest_finding ticket's zero-value nil
	// both mean "no structured detail" — omit either rather than showing an
	// empty Details section in the UI.
	if len(t.Metadata) > 0 && string(t.Metadata) != "{}" {
		dto.Metadata = t.Metadata
	}
	if t.FindingID != nil {
		dto.FindingID = i64s(*t.FindingID)
	}
	if t.ExternalFindingID != nil {
		dto.ExternalFindingID = i64s(*t.ExternalFindingID)
	}
	return dto
}

func ticketDTOs(ts []*db.Ticket) []TicketDTO {
	out := make([]TicketDTO, len(ts))
	for i, t := range ts {
		out[i] = ticketDTO(t)
	}
	return out
}

// TicketEventDTO is ticket_events' wire format, same id/timestamp convention
// as TicketDTO above.
type TicketEventDTO struct {
	ID         string `json:"id"`
	TicketID   string `json:"ticket_id"`
	EventType  string `json:"event_type"`
	Actor      string `json:"actor"`
	FromStatus string `json:"from_status,omitempty"`
	ToStatus   string `json:"to_status,omitempty"`
	Detail     string `json:"detail,omitempty"`
	CreatedAt  string `json:"created_at"`
}

func ticketEventDTO(e *db.TicketEvent) TicketEventDTO {
	dto := TicketEventDTO{
		ID:        i64s(e.ID),
		TicketID:  i64s(e.TicketID),
		EventType: e.EventType,
		Actor:     e.Actor,
		Detail:    e.Detail,
		CreatedAt: rfc3339(e.CreatedAt),
	}
	if e.FromStatus != nil {
		dto.FromStatus = *e.FromStatus
	}
	if e.ToStatus != nil {
		dto.ToStatus = *e.ToStatus
	}
	return dto
}

func ticketEventDTOs(es []*db.TicketEvent) []TicketEventDTO {
	out := make([]TicketEventDTO, len(es))
	for i, e := range es {
		out[i] = ticketEventDTO(e)
	}
	return out
}

func writeTicketError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, db.ErrTicketNotFound):
		writeErr(w, http.StatusNotFound, err.Error())
	case errors.Is(err, db.ErrTicketInvalidStatus), errors.Is(err, db.ErrTicketInvalidSeverity):
		writeErr(w, http.StatusBadRequest, err.Error())
	default:
		writeErr(w, http.StatusInternalServerError, err.Error())
	}
}

// pgListTickets filters by status/severity/assignee query params, each
// optional. GET /api/tickets?status=open&severity=high&assignee=remediation
func (s *Server) pgListTickets(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	tickets, err := pg.ListTickets(r.Context(), db.TicketFilter{
		Status:   q.Get("status"),
		Severity: q.Get("severity"),
		Assignee: q.Get("assignee"),
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tickets": ticketDTOs(tickets)})
}

func (s *Server) pgGetTicket(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad ticket id")
		return
	}
	ticket, err := pg.GetTicket(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if ticket == nil {
		writeErr(w, http.StatusNotFound, db.ErrTicketNotFound.Error())
		return
	}
	writeJSON(w, http.StatusOK, ticketDTO(ticket))
}

// ticketPatchRequest is a partial update: a nil field is left unchanged. At
// most one of Status/Assignee is expected to be set per call (each writes
// its own ticket_events row with its own semantics), but both are allowed in
// one request for a client that wants a single round-trip; they are applied
// as two sequential, independently-audited updates, not one combined event.
type ticketPatchRequest struct {
	Status   *string `json:"status"`
	Assignee *string `json:"assignee"`
	Actor    *string `json:"actor"`
	Detail   *string `json:"detail"`
}

// pgUpdateTicket applies a status change and/or a reassignment. actor
// defaults to "operator" (the UI's one human user — see server/auth.go's
// single hardcoded account) when the caller doesn't name one, so an
// automated caller (eventually the orchestrator/ package) can identify
// itself in the audit trail by passing e.g. actor: "remediation".
func (s *Server) pgUpdateTicket(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad ticket id")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxTicketRequestBytes)
	var request ticketPatchRequest
	if err := decode(w, r, &request); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if request.Status == nil && request.Assignee == nil {
		writeErr(w, http.StatusBadRequest, "nothing to update: set status and/or assignee")
		return
	}
	actor := "operator"
	if request.Actor != nil && *request.Actor != "" {
		actor = *request.Actor
	}
	detail := ""
	if request.Detail != nil {
		detail = *request.Detail
	}
	var ticket *db.Ticket
	var err error
	if request.Status != nil {
		ticket, err = pg.UpdateTicketStatus(r.Context(), id, *request.Status, actor, detail)
		if err != nil {
			writeTicketError(w, err)
			return
		}
	}
	if request.Assignee != nil {
		ticket, err = pg.AssignTicket(r.Context(), id, *request.Assignee, actor)
		if err != nil {
			writeTicketError(w, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, ticketDTO(ticket))
}

func (s *Server) pgListTicketEvents(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad ticket id")
		return
	}
	events, err := pg.ListTicketEvents(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": ticketEventDTOs(events)})
}
