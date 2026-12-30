// Package orgsync mirrors KyIdentity's org directory (/api/suite/orgs) into the orgs table, so
// every request reads its org's status from the database (tenancy spec N9).
package orgsync

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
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

// portionOrgs is about how many orgs one transaction mirrors: a listing of every org is read in portions, so an
// attempt that is cut off keeps what it wrote and the next one goes on behind it.
const portionOrgs = 200

// Poller applies one poll at a time. A failed poll leaves every org it did not reach as it was.
type Poller struct {
	db    *sql.DB
	list  ListFunc
	turn  chan struct{} // single flight: holding its one slot is running a poll
	tried map[string]time.Time
	read  time.Time // when the last poll that succeeded began; guarded by turn
	now   func() time.Time

	payments time.Time // when Payments may read next; only the elected worker's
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

// Poll asks for the orgs changed since the stored cursor and applies them in portions.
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
		var since int64
		if err := p.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(CAST(value AS BIGINT)),0) FROM server_settings WHERE key=?`, cursorKey).Scan(&since); err != nil {
			return err
		}
		_, done, err := p.apply(ctx, since)
		if err != nil {
			return err
		}
		if done {
			p.read = began
			return nil
		}
	}
}

// apply mirrors the listing behind since, a portion at a time, and reports where the next one begins and
// whether this one reached the end.
func (p *Poller) apply(ctx context.Context, since int64) (next int64, done bool, err error) {
	paid := told{}
	orgs, next, err := p.list(context.WithValue(ctx, toldKey{}, paid), since)
	if err != nil {
		return 0, false, err
	}
	if len(orgs) == 0 {
		// Standalone statements, so a no-op poll takes no writer lock. The stamp follows the
		// cursor: an empty listing reached the end and vouches for every org.
		if next != since {
			if _, err = p.db.ExecContext(storage.AtomicWrite(ctx), `INSERT INTO server_settings(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`, cursorKey, strconv.FormatInt(next, 10), p.now().UTC().Format(time.RFC3339)); err != nil {
				return 0, false, err
			}
		}
		return next, true, stampFeedRead(storage.AtomicWrite(ctx), p.db, p.now())
	}
	// A listing cut short at its page bound (a cursor below its last revision) vouches for no org.
	done = next >= orgs[len(orgs)-1].Revision
	for rest := orgs; len(rest) > 0; {
		n := portion(rest)
		cursor, last := rest[n-1].Revision, n == len(rest)
		if last {
			cursor = next
		}
		if err := p.mirror(ctx, rest[:n], paid, cursor, done && last); err != nil {
			return 0, false, err
		}
		rest = rest[n:]
	}
	if !done && next <= since {
		return 0, false, errors.New("orgsync: org list did not advance")
	}
	return next, done, nil
}

// portion is how many of orgs, listed in revision order, the next transaction mirrors: portionOrgs, and on to
// the end of a revision that several share, as the cursor can't stand inside one.
func portion(orgs []suitedir.Org) int {
	n := min(portionOrgs, len(orgs))
	for n < len(orgs) && orgs[n].Revision == orgs[n-1].Revision {
		n++
	}
	return n
}

// distinct is how many of orgs one statement can write: at most portionOrgs, and none twice. An org that
// changes while its listing is read is in it again further on.
func distinct(orgs []suitedir.Org) int {
	seen := make(map[string]bool, portionOrgs)
	for i, o := range orgs {
		if i == portionOrgs || seen[o.ID] {
			return i
		}
		seen[o.ID] = true
	}
	return len(orgs)
}

// mirror writes one portion and the cursor behind it in one transaction. end says that the listing ends with
// it: only then is the feed read, for the orgs of the portions before it too, as anything that changed since
// has a later revision.
func (p *Poller) mirror(ctx context.Context, orgs []suitedir.Org, paid told, cursor int64, end bool) error {
	ids := make([]string, len(orgs))
	for i, o := range orgs {
		ids[i] = o.ID
	}
	tx, err := p.db.BeginTx(storage.OrgWrite(ctx, ids...), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	tenancy, err := storage.TenancyOfContext(ctx, tx)
	if err != nil {
		return err
	}
	if tenancy.Multi() && tenancy.StaffOrg == "" {
		return errors.New("orgsync: staff org is not configured")
	}
	for rest := orgs; len(rest) > 0; {
		n := distinct(rest)
		if err := p.write(ctx, tx, tenancy.StaffOrg, rest[:n], paid); err != nil {
			return err
		}
		rest = rest[n:]
	}
	// Forward only: another replica's poll may be further on already.
	if _, err = tx.ExecContext(ctx, `INSERT INTO server_settings(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at WHERE CAST(server_settings.value AS BIGINT)<CAST(excluded.value AS BIGINT)`, cursorKey, strconv.FormatInt(cursor, 10), p.now().UTC().Format(time.RFC3339)); err != nil {
		return err
	}
	if end {
		if err = stampFeedRead(ctx, tx, p.now()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// mirrored is what the orgs table holds of an org; the zero value is an org it doesn't have.
type mirrored struct {
	cell     string
	revision int64
	serves   bool // by status, switch and cell; the feed's age says nothing here
}

func readMirrored(ctx context.Context, tx *sql.Tx, ids []string) (map[string]mirrored, error) {
	in, args := inList(ids)
	rows, err := tx.QueryContext(ctx, `SELECT o.id,o.home_region,o.revision,CASE WHEN o.status='active' AND o.enabled=1 AND `+storage.InServedCell("o")+` THEN 1 ELSE 0 END FROM orgs o WHERE o.id IN `+in, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]mirrored, len(ids))
	for rows.Next() {
		var id string
		var m mirrored
		var serves int
		if err := rows.Scan(&id, &m.cell, &m.revision, &serves); err != nil {
			return nil, err
		}
		m.serves = serves == 1
		out[id] = m
	}
	return out, rows.Err()
}

// inList is the SQL list and its arguments for a condition on ids, which must not be empty.
func inList(ids []string) (string, []any) {
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	return `(?` + strings.Repeat(",?", len(ids)-1) + `)`, args
}

// write mirrors orgs, none of them twice, with one statement for all of them wherever nothing ends.
func (p *Poller) write(ctx context.Context, tx *sql.Tx, staffOrg string, orgs []suitedir.Org, paid told) error {
	ids := make([]string, len(orgs))
	for i, o := range orgs {
		ids[i] = o.ID
	}
	before, err := readMirrored(ctx, tx, ids)
	if err != nil {
		return err
	}
	now := p.now().UTC()
	seen := now.Format(time.RFC3339)
	var listed []suitedir.Org
	var row []any
	for _, o := range orgs {
		if staffOrg != "" && o.ID == staffOrg && (o.Status == "deleted" || o.Status == "deletion_scheduled") {
			if o.Revision >= before[o.ID].revision {
				if err = storage.RecordAuditOutcomeTx(tx, "", "org.staff_delete_refused", "", o.ID, "denied", "status="+o.Status+",revision="+strconv.FormatInt(o.Revision, 10), "org-poll"); err != nil {
					return err
				}
			}
			continue
		}
		enabled, export := 0, int64(0)
		if o.Enabled {
			enabled = 1
		}
		if o.Export {
			export = o.Revision
		}
		// The staff org pays nothing, so it never has a payment.
		var firstPaid, paymentTold int64
		if since, ok := paid[orgAt{o.ID, o.Revision}]; ok && o.ID != staffOrg {
			firstPaid, paymentTold = min(since, now.Unix()), o.Revision
		}
		listed = append(listed, o)
		row = append(row, o.ID, o.Status, o.Revision, enabled, o.HomeRegion, seen, export, firstPaid, paymentTold)
	}
	if len(listed) == 0 {
		return nil
	}
	// A listing never moves an org back to an older revision; an equal one is the same state.
	// Deleted is final whatever is listed later: its purge deletes content and tells phones to
	// erase theirs. Only a restored backup (stale) asks KyIdentity again.
	// Cells: orgs never move. home_region is kept from first sight, since object keys and
	// purge derive from it, and a listing in another cell stops the org until it is undone.
	// Staff: KyIdentity gives the staff org a region of its own ("local"), not the cell this
	// database binds it to, and sells it no apps. Its region and enabled say nothing here; only
	// its status stops it.
	// The first payment is written once; a listing without a payment state leaves what is known.
	if _, err = tx.ExecContext(ctx, `INSERT INTO orgs(id,status,revision,enabled,home_region,seen_at,export_revision,first_payment_at,payment_revision) VALUES`+strings.Repeat(`,(?,?,?,?,?,?,?,?,?)`, len(listed))[1:]+` ON CONFLICT(id) DO UPDATE SET status=excluded.status,revision=excluded.revision,enabled=CASE WHEN orgs.id=? THEN orgs.enabled WHEN excluded.home_region=orgs.home_region THEN excluded.enabled ELSE 0 END,seen_at=excluded.seen_at,export_revision=excluded.export_revision,first_payment_at=CASE WHEN orgs.first_payment_at>0 THEN orgs.first_payment_at ELSE excluded.first_payment_at END,payment_revision=CASE WHEN excluded.payment_revision>0 THEN excluded.payment_revision ELSE orgs.payment_revision END WHERE excluded.revision>=orgs.revision AND (orgs.status<>'deleted' OR excluded.status='deleted')`, append(row, staffOrg)...); err != nil {
		return err
	}
	after, err := readMirrored(ctx, tx, ids)
	if err != nil {
		return err
	}
	var changed, deleted []string
	for _, o := range listed {
		was, is := before[o.ID], after[o.ID]
		if o.ID != staffOrg && was.cell != "" && was.cell != o.HomeRegion && o.Revision >= was.revision {
			if err = storage.RecordAuditOutcomeTx(tx, "", "org.cell_move_refused", "", o.ID, "denied", "from="+was.cell+",to="+o.HomeRegion, "org-poll"); err != nil {
				return err
			}
		}
		if is.serves && (!was.serves || o.Revision > was.revision) {
			changed = append(changed, o.ID)
		}
		// An org that stops serving is refused everywhere and keeps its sessions, devices,
		// identities and envelopes, so a resume needs no new sign-in or re-linking (spec, Lifecycle).
		if was.serves && !is.serves {
			enabled := "0"
			if o.Enabled {
				enabled = "1"
			}
			if err = storage.RecordAuditOutcomeTx(tx, "", "org.stopped", "", o.ID, "success", "status="+o.Status+",enabled="+enabled, "org-poll"); err != nil {
				return err
			}
		}
		if o.Status == "deleted" {
			deleted = append(deleted, o.ID)
		}
	}
	if len(changed) > 0 {
		if err = askAgain(ctx, tx, changed); err != nil {
			return err
		}
		if err = endExportSignIns(ctx, tx, changed, p.now()); err != nil {
			return err
		}
	}
	return endDeleted(ctx, tx, deleted)
}

// endDeleted ends the sessions and push subscriptions of the orgs of ids that are deleted here. Their native
// devices answer as revoked once the purge begins.
func endDeleted(ctx context.Context, tx *sql.Tx, ids []string) error {
	holding, err := orgsWith(ctx, tx, ids, `EXISTS(SELECT 1 FROM sessions s WHERE s.user_id=u.id) OR EXISTS(SELECT 1 FROM web_push_subscriptions w WHERE w.user_id=u.id)`)
	if err != nil {
		return err
	}
	for _, id := range holding {
		const members = `user_id IN (SELECT u.id FROM users u JOIN orgs o ON o.id=u.org_id WHERE o.id=? AND o.status='deleted')`
		if _, err := tx.ExecContext(ctx, `DELETE FROM web_push_subscriptions WHERE `+members, id); err != nil {
			return err
		}
		if err := storage.NoteEndedSessionsTx(tx, members, id); err != nil {
			return err
		}
		n, err := storage.LiveSessionsTx(tx, members, id)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE `+members, id); err != nil {
			return err
		}
		if n > 0 {
			if err = storage.RecordAuditOutcomeTx(tx, "", "org.sessions_ended", "", id, "success", "status=deleted,sessions="+strconv.FormatInt(n, 10), "org-poll"); err != nil {
				return err
			}
		}
	}
	return nil
}

// orgsWith returns those of ids that have a user u for whom cond holds: most orgs of a listing have nothing to
// end, and need no statement of their own.
func orgsWith(ctx context.Context, tx *sql.Tx, ids []string, cond string, args ...any) ([]string, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	in, all := inList(ids)
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT u.org_id FROM users u WHERE u.org_id IN `+in+` AND (`+cond+`) ORDER BY u.org_id`, append(all, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// endExportSignIns ends, as expired, the export_only sign-ins of the orgs that a new listing says serve: their
// people sign in again and can write. It goes by the listing, never by "the org serves here" alone: a token
// issued after a pause that isn't mirrored yet is export_only too, and ending that sign-in would only bring the
// next one like it. One under way during the listing is ended when it is made (auth.MintSSOSession).
func endExportSignIns(ctx context.Context, tx *sql.Tx, orgs []string, now time.Time) error {
	past := now.UTC().Add(-time.Hour).Format(time.RFC3339) // past on every replica's clock, so none renews it
	const live = `export_only=1 AND revoked_at='' AND expires_at>?`
	orgs, err := orgsWith(ctx, tx, orgs, `EXISTS(SELECT 1 FROM sessions s WHERE s.user_id=u.id AND `+live+`)`, past)
	if err != nil {
		return err
	}
	for _, org := range orgs {
		res, err := tx.ExecContext(ctx, `UPDATE sessions SET expires_at=? WHERE `+live+` AND user_id IN (SELECT id FROM users WHERE org_id=?)`, past, past, org)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			if err := storage.RecordAuditOutcomeTx(tx, "", "org.export_sign_ins_ended", "", org, "success", "sessions="+strconv.FormatInt(n, 10), "org-poll"); err != nil {
				return err
			}
		}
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
