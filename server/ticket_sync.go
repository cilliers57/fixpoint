package server

import (
	"context"
	"log"
	"time"

	"github.com/cilliers57/fixpoint/db"
)

// TicketSync is the first half of the scan -> ticket -> fix -> deploy ->
// verify loop described in docs/saas-plan/ARCHITECTURE.md: it periodically
// turns every finding that doesn't have one yet into a ticket, from two
// sources: FIXPOINT's own pentest findings (db.RecordFindingTx,
// db/finding_traffic.go) and standalone external-scanner results
// (db.RecordExternalFinding, db/external_findings.go). It never touches
// either finding-creation code path itself — it only reads findings and
// writes tickets — so a bug here can never affect a running pentest task or
// an external scanner run.
//
// Same ticker-poller shape as Scheduler/Notifier (server/scheduler.go,
// server/notifier.go): started once from server.New, dies instantly on
// shutdown (not drained), no crash-recovery state of its own needed since
// CreateTicketForFinding / CreateTicketForExternalFinding are both
// idempotent and the next tick just retries.
type TicketSync struct {
	s    *Server
	pg   *db.DB
	tick time.Duration
}

func newTicketSync(s *Server) *TicketSync {
	return &TicketSync{s: s, pg: s.m.pg, tick: 10 * time.Second}
}

// Run loops until ctx is done, ticking the sync. Started once from server.New.
func (ts *TicketSync) Run(ctx context.Context) {
	if ts.pg == nil {
		return
	}
	ticker := time.NewTicker(ts.tick)
	defer ticker.Stop()
	ts.step(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			ts.step(ctx)
		}
	}
}

func (ts *TicketSync) step(ctx context.Context) {
	findings, err := ts.pg.ListFindingsMissingTickets(ctx)
	if err != nil {
		log.Printf("[ticket-sync] list findings: %v", err)
		return
	}
	for _, f := range findings {
		if ctx.Err() != nil {
			return
		}
		if _, created, err := ts.pg.CreateTicketForFinding(ctx, f.ID, f.Title, f.Severity); err != nil {
			log.Printf("[ticket-sync] create ticket for finding %d: %v", f.ID, err)
		} else if created {
			log.Printf("[ticket-sync] created ticket for finding %d (%s)", f.ID, f.Severity)
		}
	}

	// Second source: external scanners (Trivy, Grype, Nuclei, ...) that
	// record into external_findings (db/external_findings.go) rather than
	// the pentest exploration graph. Same idempotent create, different table.
	externalFindings, err := ts.pg.ListExternalFindingsMissingTickets(ctx)
	if err != nil {
		log.Printf("[ticket-sync] list external findings: %v", err)
		return
	}
	for _, f := range externalFindings {
		if ctx.Err() != nil {
			return
		}
		if _, created, err := ts.pg.CreateTicketForExternalFinding(ctx, f.ID, f.Title, f.Severity, db.ExternalFindingNotes(f), f.VulnClass, f.Metadata); err != nil {
			log.Printf("[ticket-sync] create ticket for external finding %d: %v", f.ID, err)
		} else if created {
			log.Printf("[ticket-sync] created ticket for external finding %d (%s)", f.ID, f.Severity)
		}
	}
}
