package server

import (
	"errors"
	"net/http"

	"github.com/Autumn-27/artex/db"
)

const maxTicketRequestBytes = 16 << 10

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
	writeJSON(w, http.StatusOK, map[string]any{"tickets": tickets})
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
	writeJSON(w, http.StatusOK, ticket)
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
	writeJSON(w, http.StatusOK, ticket)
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
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}
