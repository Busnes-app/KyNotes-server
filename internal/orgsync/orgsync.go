// Package orgsync mirrors KyIdentity's org directory (/api/suite/orgs) into the orgs table, so
// every request reads its org's status from the database (tenancy spec N9).
package orgsync

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// cursorKey is the server_settings row holding the revision to ask for next. It was org_poll_revision
// before orgs.export_revision: under the new name an upgraded server reads every org once more, also those
// whose revision an older one took without that field, before or during a rolling update.
const cursorKey = "org_feed_revision"

// ListFunc is suitedir.Client.Orgs.
type ListFunc func(ctx context.Context, since int64) ([]suitedir.Org, int64, error)

// Poller applies one poll at a time. A failed poll changes nothing.
type Poller struct {
	db    *sql.DB
	list  ListFunc
	turn  chan struct{} // single flight: holding its one slot is running a poll
	tried map[string]time.Time
	read  time.Time // when the last poll that succeeded began; guarded by turn
	now   func() time.Time
}

func New(db *sql.DB, list ListFunc) *Poller {
	return &Poller{db: db, list: list, turn: make(chan struct{}, 1), tried: map[string]time.Time{}, now: time.Now}
}

// acquire waits for the poll slot, or gives up when ctx ends, so no caller waits past its own
// bound behind a slow poll.
func (p *Poller) acquire(ctx context.Context) error {
	select {
	case p.turn <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *Poller) release() { <-p.turn }

// Poll asks for the orgs changed since the stored cursor and applies each listing in one transaction.
func (p *Poller) Poll(ctx context.Context) error {
	if err := p.acquire(ctx); err != nil {
		return err
	}
	defer p.release()
	return p.poll(ctx)
}

// Refresh returns once a poll that began after the call has succeeded, so what the caller was just
// told about an org is mirrored. Calls that wait behind one poll share it.
func (p *Poller) Refresh(ctx context.Context) error {
	asked := p.now()
	if err := p.acquire(ctx); err != nil {
		return err
	}
	defer p.release()
	if p.read.After(asked) {
		return nil
	}
	return p.poll(ctx)
}

// poll applies listings until one reaches the end. A listing cut short at its page bound is kept, so
// the next poll goes on from there if this one fails.
func (p *Poller) poll(ctx context.Context) error {
	began := p.now()
	for {
		done, err := p.apply(ctx)
		if err != nil {
			return err
		}
		if done {
			p.read = began
			return nil
		}
	}
}

// apply mirrors one listing and reports whether it reached the end.
func (p *Poller) apply(ctx context.Context) (done bool, err error) {
	var since int64
	if err := p.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(CAST(value AS BIGINT)),0) FROM server_settings WHERE key=?`, cursorKey).Scan(&since); err != nil {
		return false, err
	}
	orgs, next, err := p.list(ctx, since)
	if err != nil {
		return false, err
	}
	if len(orgs) == 0 {
		// Standalone statements, so a no-op poll takes no writer lock. The stamp follows the
		// cursor: an empty listing reached the end and vouches for every org.
		if next != since {
			if _, err = p.db.ExecContext(storage.AtomicWrite(ctx), `INSERT INTO server_settings(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`, cursorKey, strconv.FormatInt(next, 10), p.now().UTC().Format(time.RFC3339)); err != nil {
				return false, err
			}
		}
		return true, stampFeedRead(storage.AtomicWrite(ctx), p.db, p.now())
	}
	changedOrgs := make([]string, len(orgs))
	for i, o := range orgs {
		changedOrgs[i] = o.ID
	}
	tx, err := p.db.BeginTx(storage.OrgWrite(ctx, changedOrgs...), nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	tenancy, err := storage.TenancyOfContext(ctx, tx)
	if err != nil {
		return false, err
	}
	if tenancy.Multi() && tenancy.StaffOrg == "" {
		return false, errors.New("orgsync: staff org is not configured")
	}
	seen := p.now().UTC().Format(time.RFC3339)
	serves := `SELECT count(*) FROM orgs o WHERE o.id=? AND o.status='active' AND o.enabled=1 AND ` + storage.InServedCell("o")
	for _, o := range orgs {
		enabled, export := 0, int64(0)
		if o.Enabled {
			enabled = 1
		}
		if o.Export {
			export = o.Revision
		}
		var before int
		if err = tx.QueryRowContext(ctx, serves, o.ID).Scan(&before); err != nil {
			return false, err
		}
		var cell string
		var revision int64
		if err = tx.QueryRowContext(ctx, `SELECT home_region,revision FROM orgs WHERE id=?`, o.ID).Scan(&cell, &revision); err != nil && err != sql.ErrNoRows {
			return false, err
		}
		staff := tenancy.StaffOrg != "" && o.ID == tenancy.StaffOrg
		if staff && (o.Status == "deleted" || o.Status == "deletion_scheduled") {
			if o.Revision >= revision {
				if err = storage.RecordAuditOutcomeTx(tx, "", "org.staff_delete_refused", "", o.ID, "denied", "status="+o.Status+",revision="+strconv.FormatInt(o.Revision, 10), "org-poll"); err != nil {
					return false, err
				}
			}
			continue
		}
		// A listing never moves an org back to an older revision; an equal one is the same state.
		// Deleted is final whatever is listed later: its purge deletes content and tells phones to
		// erase theirs. Only a restored backup (stale) asks KyIdentity again.
		// Cells: orgs never move. home_region is kept from first sight, since object keys and
		// purge derive from it, and a listing in another cell stops the org until it is undone.
		// Staff: KyIdentity gives the staff org a region of its own ("local"), not the cell this
		// database binds it to, and sells it no apps. Its region and enabled say nothing here; only
		// its status stops it.
		if _, err = tx.ExecContext(ctx, `INSERT INTO orgs(id,status,revision,enabled,home_region,seen_at,export_revision) VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET status=excluded.status,revision=excluded.revision,enabled=CASE WHEN ?=1 THEN orgs.enabled WHEN excluded.home_region=orgs.home_region THEN excluded.enabled ELSE 0 END,seen_at=excluded.seen_at,export_revision=excluded.export_revision WHERE excluded.revision>=orgs.revision AND (orgs.status<>'deleted' OR excluded.status='deleted')`, o.ID, o.Status, o.Revision, enabled, o.HomeRegion, seen, export, staff); err != nil {
			return false, err
		}
		if !staff && cell != "" && cell != o.HomeRegion && o.Revision >= revision {
			if err = storage.RecordAuditOutcomeTx(tx, "", "org.cell_move_refused", "", o.ID, "denied", "from="+cell+",to="+o.HomeRegion, "org-poll"); err != nil {
				return false, err
			}
		}
		var after int
		if err = tx.QueryRowContext(ctx, serves, o.ID).Scan(&after); err != nil {
			return false, err
		}
		if after == 1 && (before == 0 || o.Revision > revision) {
			if err = askAgain(ctx, tx, o.ID); err != nil {
				return false, err
			}
			if err = endExportSignIns(ctx, tx, o.ID, p.now()); err != nil {
				return false, err
			}
		}
		// An org that stops serving is refused everywhere and keeps its sessions, devices,
		// identities and envelopes, so a resume needs no new sign-in or re-linking (spec, Lifecycle).
		if before == 1 && after == 0 {
			if err = storage.RecordAuditOutcomeTx(tx, "", "org.stopped", "", o.ID, "success", "status="+o.Status+",enabled="+strconv.Itoa(enabled), "org-poll"); err != nil {
				return false, err
			}
		}
		// A deleted org's sessions and push subscriptions end with the change. Its native devices answer as
		// revoked once its purge begins.
		if o.Status == "deleted" {
			const members = `user_id IN (SELECT u.id FROM users u JOIN orgs o ON o.id=u.org_id WHERE o.id=? AND o.status='deleted')`
			if _, err := tx.ExecContext(ctx, `DELETE FROM web_push_subscriptions WHERE `+members, o.ID); err != nil {
				return false, err
			}
			if err := storage.NoteEndedSessionsTx(tx, members, o.ID); err != nil {
				return false, err
			}
			n, err := storage.LiveSessionsTx(tx, members, o.ID)
			if err != nil {
				return false, err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE `+members, o.ID); err != nil {
				return false, err
			}
			if n > 0 {
				if err = storage.RecordAuditOutcomeTx(tx, "", "org.sessions_ended", "", o.ID, "success", "status="+o.Status+",sessions="+strconv.FormatInt(n, 10), "org-poll"); err != nil {
					return false, err
				}
			}
		}
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO server_settings(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`, cursorKey, strconv.FormatInt(next, 10), seen); err != nil {
		return false, err
	}
	// A listing cut short at its page bound (a cursor below its last revision) vouches for no org.
	done = next >= orgs[len(orgs)-1].Revision
	if done {
		if err = stampFeedRead(ctx, tx, p.now()); err != nil {
			return false, err
		}
	}
	if err = tx.Commit(); err == nil && !done && next <= since {
		err = errors.New("orgsync: org list did not advance")
	}
	return done, err
}

// endExportSignIns ends, as expired, the export_only sign-ins of an org that a new listing says serves: their
// people sign in again and can write. It goes by the listing, never by "the org serves here" alone: a token
// issued after a pause that isn't mirrored yet is export_only too, and ending that sign-in would only bring the
// next one like it. One under way during the listing is ended when it is made (auth.MintSSOSession).
func endExportSignIns(ctx context.Context, tx *sql.Tx, org string, now time.Time) error {
	past := now.UTC().Add(-time.Hour).Format(time.RFC3339) // past on every replica's clock, so none renews it
	res, err := tx.ExecContext(ctx, `UPDATE sessions SET expires_at=? WHERE export_only=1 AND revoked_at='' AND expires_at>? AND user_id IN (SELECT id FROM users WHERE org_id=?)`, past, past, org)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return storage.RecordAuditOutcomeTx(tx, "", "org.export_sign_ins_ended", "", org, "success", "sessions="+strconv.FormatInt(n, 10), "org-poll")
	}
	return nil
}

// stampFeedRead records a feed read that reached the end, at the database's time.
func stampFeedRead(ctx context.Context, tx interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, now time.Time) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO server_settings(key,value,updated_at) VALUES(?,CAST(unixepoch() AS TEXT),?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`, storage.OrgFeedReadKey, now.UTC().Format(time.RFC3339))
	return err
}

// unknownGate is how often one unmirrored org ID may trigger a poll (spec, Sign-in, step 2).
const unknownGate = 10 * time.Second

// Await makes an unmirrored org known if KyIdentity lists it: one poll, shared with any poll
// already running, at most once every unknownGate per org ID. It reports whether org is now
// mirrored. The caller bounds the wait with ctx (the sign-in waits 5 s).
func (p *Poller) Await(ctx context.Context, org string) (bool, error) {
	mirrored := func() (bool, error) {
		var n int
		err := p.db.QueryRowContext(ctx, `SELECT count(*) FROM orgs WHERE id=?`, org).Scan(&n)
		return n > 0, err
	}
	if ok, err := mirrored(); ok || err != nil {
		return ok, err
	}
	if err := p.acquire(ctx); err != nil {
		return false, nil // the caller's wait ended behind a running poll: still unmirrored
	}
	defer p.release()
	if ok, err := mirrored(); ok || err != nil { // a poll ahead of us may have listed it
		return ok, err
	}
	now := p.now()
	if last, ok := p.tried[org]; ok && now.Sub(last) < unknownGate {
		return false, nil
	}
	for id, at := range p.tried { // bounded: entries live unknownGate
		if now.Sub(at) >= unknownGate {
			delete(p.tried, id)
		}
	}
	p.tried[org] = now
	if err := p.poll(ctx); err != nil {
		return false, err
	}
	return mirrored()
}
