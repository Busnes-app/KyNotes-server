package orgsync

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kynotes-server/internal/logging"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

const (
	reportBatch  = 250 // below both the 500-report and 64 KiB wire limits, even at maximum integers
	minWant      = 256 << 20
	maxPoolBytes = 1 << 53
	// flightBytes bounds the growth a report reserves for its own round trip (see prepare).
	flightBytes = 64 << 20
)

// Changed only by a test of what a round does, not of how long it may take (unhurried).
var (
	// A batch never waits for a busy org: it takes the free ones, then tries each busy org alone,
	// earliest grant expiry first, waiting at most busyWait for it, all within busyBudget a round.
	// An org still busy stays due and is tried again at the next call (each second).
	busyWait   = 250 * time.Millisecond
	busyBudget = 2 * time.Second
	// batchTxLimit bounds a batch's writer transaction as a whole, lock waits, statements and
	// commit included; a single org's transaction gets its wait (at most busyWait) the same way.
	batchTxLimit = time.Second
)

// Reporter renews org grants on the elected worker. Call each second: ordinary changes report
// at most once per minute; half-consumed grants and lower usage report at the next call.
type Reporter struct {
	DB          *sql.DB
	Dir         suitedir.Client
	Log         *logging.Logger // optional; names an org left out of a round by its opaque ID only
	now         func() time.Time
	reconcileAt time.Time
	// since is when this process first reported. An unanswered report (poolState.unanswered) from
	// before it does not wait out its retry minute: its answer may have died with its process.
	since time.Time
	// owed holds answers that take headroom away but found their org's key busy (send): the lower
	// cap counts already (lowerCap), and each round installs the rest first, until it is in.
	owed map[string]owedAnswer
}

// owedAnswer is an answer that takes headroom away (takesAway) and could not be installed yet.
type owedAnswer struct {
	report storageReport
	result storageResult
	sent   time.Time
}

type storageReport struct {
	OrgID     string `json:"org_id"`
	UsedBytes int64  `json:"used_bytes"`
	Seq       int64  `json:"seq"`
	WantBytes int64  `json:"want_bytes"`
	charged   int64  // UsedBytes less the flight reservation
	ceiling   int64  // the cap prepare stored while the report is out
	granted   int64  // the last answered ceiling, which counts again if no answer comes
	attempted time.Time
}

type storageResult struct {
	OrgID        string `json:"org_id"`
	Result       string `json:"result"`
	Seq          *int64 `json:"seq"`
	CeilingBytes *int64 `json:"ceiling_bytes"`
	TTLSeconds   *int64 `json:"ttl_seconds"`
	PoolBytes    *int64 `json:"pool_bytes"`
	OrgUsedBytes *int64 `json:"org_used_bytes"`
	OverSince    *int64 `json:"over_since"`
}

func (r *Reporter) clock() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

func (r *Reporter) Report(ctx context.Context) (err error) {
	tenancy, err := storage.TenancyOfContext(ctx, r.DB)
	if err != nil || !tenancy.Multi() {
		return err
	}
	if r.since.IsZero() {
		r.since = r.clock()
	}
	// An owed answer that fails is tried again next round and stops no other org's report.
	owedErr := r.payOwed(ctx)
	defer func() { err = errors.Join(owedErr, err) }()
	// Keep stopped orgs with an old grant so their next report releases it.
	query := `SELECT o.id FROM orgs o LEFT JOIN org_pool p ON p.org_id=o.id WHERE ` + storage.InServedCell("o") + ` AND o.id<>? AND ((o.status='active' AND o.enabled=1) OR p.org_id IS NOT NULL)`
	args := []any{tenancy.StaffOrg}
	if storage.IsPostgres(r.DB) {
		now := r.clock()
		if now.Before(r.reconcileAt) {
			query += ` AND o.id IN (SELECT org_id FROM org_usage WHERE report_after<=?)`
			args = append(args, now.UnixMicro())
		} else {
			r.reconcileAt = now.Add(10 * time.Minute)
		}
	}
	rows, err := r.DB.QueryContext(ctx, query+` ORDER BY o.id`, args...)
	if err != nil {
		return err
	}
	var orgs []string
	for rows.Next() {
		var org string
		if err := rows.Scan(&org); err != nil {
			rows.Close()
			return err
		}
		orgs = append(orgs, org)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	round := &busyRound{until: time.Now().Add(busyBudget)}
	var batch, due []storageReport
	var busy []string
	add := func(got []storageReport, gotErr error) error {
		if gotErr != nil {
			// prepare already committed the earlier chunks' caps: send them now rather than leave
			// those orgs capped until the retry a minute later.
			if len(batch) > 0 {
				gotErr = errors.Join(gotErr, r.send(ctx, batch, round))
			}
			return gotErr
		}
		batch = append(batch, got...)
		if len(batch) >= reportBatch {
			if err := r.send(ctx, batch[:reportBatch], round); err != nil {
				return err
			}
			batch = batch[reportBatch:]
		}
		return nil
	}
	for chunk := range slices.Chunk(orgs, reportBatch) {
		var more []string
		due, more, err = r.prepare(ctx, chunk, 0)
		busy = append(busy, more...)
		if err := add(due, err); err != nil {
			return err
		}
	}
	for _, org := range r.earliestExpiry(ctx, busy) {
		wait := round.wait()
		if wait <= 0 {
			r.leaveOut(org, "org_busy")
			continue
		}
		var still []string
		due, still, err = r.prepare(ctx, []string{org}, wait)
		if len(still) > 0 {
			r.leaveOut(org, "org_busy")
		}
		if err := add(due, err); err != nil {
			return err
		}
	}
	if len(batch) > 0 {
		return r.send(ctx, batch, round)
	}
	return nil
}

// busyRound is what is left of a round's busyBudget, shared by prepare and send.
type busyRound struct{ until time.Time }

func (b *busyRound) wait() time.Duration { return min(busyWait, time.Until(b.until)) }

// earliestExpiry orders busy orgs by their current grant's expiry, soonest (or none) first, so a
// short budget goes to the grants closest to running out. A plain read: it takes no lock, and if
// it fails the given order stands.
func (r *Reporter) earliestExpiry(ctx context.Context, orgs []string) []string {
	if len(orgs) < 2 {
		return orgs
	}
	args := make([]any, len(orgs))
	for i, org := range orgs {
		args[i] = org
	}
	rows, err := r.DB.QueryContext(ctx, `SELECT org_id, expires_at FROM org_pool WHERE org_id IN (?`+strings.Repeat(",?", len(orgs)-1)+`)`, args...)
	if err != nil {
		return orgs
	}
	defer rows.Close()
	until := make(map[string]time.Time, len(orgs))
	for rows.Next() {
		var org, at string
		if rows.Scan(&org, &at) != nil {
			return orgs
		}
		until[org], _ = time.Parse(time.RFC3339Nano, at) // none or unreadable: the zero time, first
	}
	if rows.Err() != nil {
		return orgs
	}
	sorted := slices.Clone(orgs)
	slices.SortStableFunc(sorted, func(a, b string) int { return until[a].Compare(until[b]) })
	return sorted
}

// beginOrgs opens a writer transaction for orgs. wait 0 is a batch that never waits for an org: it
// holds only the orgs whose keys were free and returns the rest as busy. wait > 0 is one org whose
// locks each wait at most that long; not granted, it is busy. A batch whose later lock gave up
// (a writer outside the protocol) is busy as a whole, so each org is then tried alone.
func (r *Reporter) beginOrgs(ctx context.Context, orgs []string, wait time.Duration) (tx *sql.Tx, held, busy []string, err error) {
	if wait > 0 {
		tx, err = r.DB.BeginTx(storage.OrgWriteWithin(ctx, wait, orgs...), nil)
		if storage.WriteBusy(err) {
			return nil, nil, orgs, nil
		}
		return tx, orgs, nil, err
	}
	txCtx, got := storage.OrgTryWrite(ctx, orgs...)
	if tx, err = r.DB.BeginTx(txCtx, nil); err != nil {
		if storage.WriteBusy(err) {
			return nil, nil, orgs, nil
		}
		return nil, nil, nil, err
	}
	have := got.Orgs()
	for _, org := range orgs {
		if slices.Contains(have, org) {
			held = append(held, org)
		} else {
			busy = append(busy, org)
		}
	}
	if len(held) == 0 {
		return nil, nil, busy, tx.Rollback()
	}
	return tx, held, busy, nil
}

// poolState is what prepare and send read about one org under its writer lock.
type poolState struct {
	fresh          bool // no org_pool row yet
	serving        bool
	unanswered     bool // the last prepared report's answer was never installed
	reported, pool int64
	grant          storage.PoolGrant
	attempted      string
	used           int64 // OrgChargedBytesAt
	nextExpiry     int64 // unix micros of the next live upload or share expiry, 0 if none
}

// rowsErr closes rows and reports whether they were all read: a lock timeout or deadline while
// reading ends the loop early and only rows.Err says so. Callers treat that one as busy
// (storage.WriteBusy) and roll back, so no half-read batch is acted on.
func rowsErr(rows *sql.Rows) error {
	if err := rows.Close(); err != nil {
		return err
	}
	return rows.Err()
}

// readPoolStates reads orgs' grants, serving state, charge and next expiry in two statements,
// whatever the number of orgs. An org no longer in the database has no entry.
func (r *Reporter) readPoolStates(ctx context.Context, tx *sql.Tx, orgs []string, now time.Time) (map[string]poolState, error) {
	cutoff := now.UTC().Format(time.RFC3339)
	args := []any{cutoff}
	for _, org := range orgs {
		args = append(args, org)
	}
	rows, err := tx.QueryContext(ctx, `SELECT o.id, o.status='active' AND o.enabled=1, p.org_id IS NULL, COALESCE(p.seq<>p.answered_seq,FALSE),
 COALESCE(p.reported_bytes,0), COALESCE(p.ceiling_bytes,0), COALESCE(p.pool_bytes,0), COALESCE(p.expires_at,''), COALESCE(p.attempted_at,''),
 COALESCE(p.answered_seq,0), COALESCE(p.granted_bytes,0), COALESCE(p.granted_at,0), COALESCE(p.granted_seq,0), unixepoch(),
 COALESCE((SELECT MIN(expires_at) FROM upload_sessions WHERE org_id=o.id AND status='pending' AND expires_at>?1),''),
 COALESCE((SELECT MIN(expires_at) FROM sealed_share_links WHERE org_id=o.id AND revoked_at='' AND expires_at>?1),'')
 FROM orgs o LEFT JOIN org_pool p ON p.org_id=o.id WHERE o.id IN (?`+strings.Repeat(",?", len(orgs)-1)+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	states := make(map[string]poolState, len(orgs))
	for rows.Next() {
		var org, upload, link string
		var st poolState
		if err := rows.Scan(&org, &st.serving, &st.fresh, &st.unanswered, &st.reported, &st.grant.Ceiling, &st.pool, &st.grant.Expires, &st.attempted,
			&st.grant.AnsweredSeq, &st.grant.Granted, &st.grant.GrantedAt, &st.grant.GrantedSeq, &st.grant.Now, &upload, &link); err != nil {
			return nil, err
		}
		for _, at := range []string{upload, link} {
			if t, err := time.Parse(time.RFC3339Nano, at); err == nil && (st.nextExpiry == 0 || t.UnixMicro() < st.nextExpiry) {
				st.nextExpiry = t.UnixMicro()
			}
		}
		states[org] = st
	}
	if err := rowsErr(rows); err != nil {
		return nil, err
	}
	used, err := storage.OrgsChargedBytesAt(ctx, r.DB, tx, orgs, now)
	if err != nil {
		return nil, err
	}
	for org, st := range states {
		n, charged := used[org]
		if !charged {
			delete(states, org)
			continue
		}
		st.used = n
		states[org] = st
	}
	return states, nil
}

// leaveOut logs an org left out of this round by its opaque ID only; the others still report.
func (r *Reporter) leaveOut(org, reason string) {
	if r.Log != nil {
		r.Log.Warn("storage_report_skipped", "org_id", org, "reason_code", reason)
	}
}

// prepare snapshots usage and caps growth for a batch of orgs in one short writer transaction,
// which holds every org's lock and costs a fixed number of statements. KyIdentity replaces the
// old grant on receipt with used_bytes plus new headroom, which may be none, and frees the rest
// for other apps. So the report reserves a flight allowance inside the old grant (used_bytes =
// charged + flight), and until an answer, growth is capped at that figure: both the old grant and
// any new one cover it, so a save during the round trip still passes. A report that isn't answered
// in time leaves the last answered ceiling (granted_bytes), which it never touches, to count again
// (storage.PoolGrant): the owner accepts that an answer lost on its way may have given the rest
// away already. It returns the orgs due a report, in order.
//
// It never waits for a busy org (beginOrgs): orgs whose writer key another transaction holds are
// returned as busy, untouched and still due, for Report to try alone.
func (r *Reporter) prepare(ctx context.Context, all []string, wait time.Duration) ([]storageReport, []string, error) {
	ctx, cancel := context.WithTimeout(ctx, txLimit(wait))
	defer cancel()
	tx, orgs, busy, err := r.beginOrgs(ctx, all, wait)
	if err != nil || len(orgs) == 0 {
		return nil, busy, err
	}
	defer tx.Rollback()
	due, err := r.prepareHeld(ctx, tx, orgs)
	if err == nil {
		err = tx.Commit()
	}
	if storage.WriteBusy(err) {
		return nil, all, nil
	}
	if err != nil {
		return nil, busy, err
	}
	return due, busy, nil
}

func (r *Reporter) prepareHeld(ctx context.Context, tx *sql.Tx, orgs []string) ([]storageReport, error) {
	pg := storage.IsPostgres(r.DB)
	now := r.clock()
	states, err := r.readPoolStates(ctx, tx, orgs, now)
	if err != nil {
		return nil, err
	}
	var due []storageReport
	var caps []int64
	var later []reportAfter
	for _, org := range orgs {
		st, ok := states[org]
		if !ok { // removed since the list was read
			r.leaveOut(org, "org_missing")
			continue
		}
		if st.used < 0 || st.used > maxPoolBytes {
			// Its grant stays as it is; the others in the chunk still report. Look again in a minute.
			r.leaveOut(org, "usage_outside_wire_limit")
			if pg {
				later = append(later, reportAfter{org, now.Add(time.Minute).UnixMicro(), 0})
			}
			continue
		}
		until, _ := time.Parse(time.RFC3339Nano, st.grant.Expires)
		tried, _ := time.Parse(time.RFC3339Nano, st.attempted)
		if st.unanswered && tried.Before(r.since) {
			tried = time.Time{} // an earlier process's report: send it again now
		}
		var next int64
		if !st.fresh {
			next = nextReportAfter(st.serving, st.unanswered, st.used, st.reported, st.grant.Ceiling, until, tried, now)
		}
		if next != 0 {
			if pg {
				later = append(later, reportAfter{org, next, st.nextExpiry})
			}
			continue
		}
		last, err := st.grant.Last(now)
		if err != nil {
			last = 0 // no answer that counts: nothing to reserve in
		}
		var flight int64
		if st.serving && last > st.used {
			flight = min(last-st.used, flightBytes)
		}
		rep := storageReport{OrgID: org, UsedBytes: st.used + flight, charged: st.used, ceiling: min(last, st.used+flight), granted: last, attempted: now}
		if st.serving {
			rep.WantBytes = max(minWant, st.pool/10)
		}
		due = append(due, rep)
		caps = append(caps, rep.ceiling)
	}
	if err := setReportAfter(ctx, tx, later); err != nil {
		return nil, err
	}
	if len(due) > 0 {
		seqs, err := allocateSeqs(ctx, tx, pg, len(due))
		if err != nil {
			return nil, err
		}
		values, args := make([]string, len(due)), make([]any, 0, 4*len(due))
		attempted := now.UTC().Format(time.RFC3339Nano)
		for i := range due {
			due[i].Seq = seqs[i]
			values[i] = "(?,?,?,?,unixepoch())"
			args = append(args, due[i].OrgID, seqs[i], attempted, caps[i])
		}
		// A new row's ceiling is min(0, usage) = 0, the column default.
		if _, err := tx.ExecContext(ctx, `INSERT INTO org_pool(org_id,seq,attempted_at,ceiling_bytes,sent_at) VALUES `+strings.Join(values, ",")+
			` ON CONFLICT(org_id) DO UPDATE SET seq=excluded.seq,attempted_at=excluded.attempted_at,ceiling_bytes=excluded.ceiling_bytes,sent_at=excluded.sent_at`, args...); err != nil {
			return nil, err
		}
	}
	return due, nil
}

// allocateSeqs returns n rising report sequence numbers above every stored one.
func allocateSeqs(ctx context.Context, tx *sql.Tx, pg bool, n int) ([]int64, error) {
	seqs := make([]int64, 0, n)
	var last int64
	if !pg {
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq),0) FROM org_pool`).Scan(&last); err != nil {
			return nil, err
		}
	} else {
		// Nontransactional sequence survives rollback. The org locks and the single elected
		// reporter serialize allocation and resync, including after a restored database has
		// received a higher seq in a stale response.
		rows, err := tx.QueryContext(ctx, `SELECT nextval('org_storage_report_seq'), (SELECT COALESCE(MAX(seq),0) FROM org_pool) FROM generate_series(1,?)`, n)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var seq int64
			if err := rows.Scan(&seq, &last); err != nil {
				return nil, err
			}
			seqs = append(seqs, seq)
		}
		if err := rowsErr(rows); err != nil {
			return nil, err
		}
		slices.Sort(seqs)
		if len(seqs) == n && seqs[0] > last {
			return seqs, nil
		}
	}
	if last > math.MaxInt64-int64(n) {
		return nil, errors.New("storage pool: sequence exhausted")
	}
	if pg {
		if _, err := tx.ExecContext(ctx, `SELECT setval('org_storage_report_seq',?)`, last+int64(n)); err != nil {
			return nil, err
		}
	}
	seqs = seqs[:0]
	for i := range n {
		seqs = append(seqs, last+1+int64(i))
	}
	return seqs, nil
}

// nextReportAfter is when an org reports next, 0 for now. An unanswered report keeps none of the
// shortcuts below: the answer it lost may have changed or ended the grant.
func nextReportAfter(serving, unanswered bool, used, reported, ceiling int64, until, tried, now time.Time) int64 {
	retryAt, renewAt := tried.Add(time.Minute), until.Add(-450*time.Second)
	halfSpent := ceiling > reported && used > reported && used-reported >= (ceiling-reported+1)/2
	switch {
	// In an outage growth goes on (storage.PoolGrantOutage), so a figure that changed is no reason to hurry.
	case unanswered && now.Before(retryAt):
		return retryAt.UnixMicro()
	case unanswered:
		return 0
	case !serving && used == reported && ceiling == 0:
		return math.MaxInt64
	// Only usable headroom earns the unchanged-usage shortcut.
	case serving && ceiling > used && used == reported && (now.Before(retryAt) || now.Before(renewAt)):
		return max(retryAt.UnixMicro(), renewAt.UnixMicro())
	// Retry failures and zero grants once per minute. A lower figure is reported immediately.
	case used >= reported && now.Before(retryAt) && !halfSpent:
		return retryAt.UnixMicro()
	default:
		return 0
	}
}

// reportAfter is an org's next report time and its next upload or share expiry (0 if none).
type reportAfter struct {
	org          string
	next, expiry int64
}

// setReportAfter stores the next report time of orgs in one statement (PostgreSQL only). The
// org writer locks cover both the usage snapshot and the new hint. Expiry can change the charge
// without a write, so wake for the next live reservation or link.
func setReportAfter(ctx context.Context, tx *sql.Tx, after []reportAfter) error {
	if len(after) == 0 {
		return nil
	}
	orgs, next := make([]string, len(after)), make([]int64, len(after))
	for i, a := range after {
		orgs[i], next[i] = a.org, a.next
		if a.expiry != 0 {
			next[i] = min(next[i], a.expiry)
		}
	}
	_, err := tx.ExecContext(ctx, `UPDATE org_usage SET report_after=v.next FROM unnest(?::text[],?::bigint[]) AS v(org,next)
 WHERE org_usage.org_id=v.org AND org_usage.report_after<>v.next`, orgs, next)
	return err
}

var errAnswer = errors.New("storage pool: the answer does not match the reports")

func (r *Reporter) send(ctx context.Context, reports []storageReport, round *busyRound) error {
	u, err := url.Parse(r.Dir.Issuer)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Scheme != "https" && !(u.Scheme == "http" && loopback(u.Hostname()))) {
		return errors.New("storage pool: the issuer must be an HTTPS URL")
	}
	body, err := json.Marshal(map[string]any{"reports": reports})
	if err != nil {
		return err
	}
	if len(body) > 64<<10 {
		return errors.New("storage pool: report exceeds wire limit")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.JoinPath("api", "suite", "storage").String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.SetBasicAuth(r.Dir.ClientID, r.Dir.ClientSecret)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	client := http.Client{Timeout: 15 * time.Second}
	if r.Dir.HTTP != nil {
		client = *r.Dir.HTTP
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return errors.New("redirects are refused") }
	sent := r.clock()
	resp, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("storage pool: request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("storage pool: KyIdentity answered %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil {
		return err
	}
	var answer struct {
		Results []storageResult `json:"results"`
	}
	if len(raw) > 1<<20 || json.Unmarshal(raw, &answer) != nil || len(answer.Results) != len(reports) {
		return errAnswer
	}
	for i, res := range answer.Results {
		if res.OrgID != reports[i].OrgID {
			return errAnswer
		}
		if res.Result == "unknown_org" {
			continue // KyIdentity holds no grant: stored below as none
		}
		if (res.Result != "ok" && res.Result != "stale") || res.Seq == nil || res.CeilingBytes == nil || res.TTLSeconds == nil || res.PoolBytes == nil || res.OrgUsedBytes == nil {
			return errAnswer
		}
		if *res.Seq < reports[i].Seq || (res.Result == "ok" && *res.Seq != reports[i].Seq) || *res.TTLSeconds != 900 || *res.CeilingBytes < 0 || *res.CeilingBytes > maxPoolBytes || *res.PoolBytes < 0 || *res.PoolBytes > maxPoolBytes || *res.OrgUsedBytes < 0 || *res.OrgUsedBytes > maxPoolBytes {
			return errAnswer
		}
	}
	// Every answer that can be installed now is; an org whose writer key is busy is tried alone
	// within the round's budget. One still busy keeps its prepared cap (both grants cover it) and
	// reports again after its retry minute, with a higher seq, so the unused answer costs nothing.
	answers := make(map[string]storageResult, len(answer.Results))
	byOrg := make(map[string]storageReport, len(reports))
	orgs := make([]string, len(reports))
	for i, report := range reports {
		orgs[i] = report.OrgID
		answers[report.OrgID] = answer.Results[i]
		byOrg[report.OrgID] = report
	}
	busy, err := r.install(ctx, orgs, byOrg, answers, sent, 0)
	if err != nil {
		return err
	}
	// Owed before anything else can fail, so the next round tries again whatever ends this one.
	var failed error
	for _, org := range busy {
		if takesAway(byOrg[org], answers[org]) {
			r.owe(byOrg[org], answers[org], sent)
			failed = errors.Join(failed, r.lowerCap(ctx, byOrg[org], answers[org]))
		}
	}
	for _, org := range r.earliestExpiry(ctx, busy) {
		wait := round.wait()
		if wait > 0 {
			var still []string
			if still, err = r.install(ctx, []string{org}, byOrg, answers, sent, wait); err != nil {
				return errors.Join(failed, err)
			}
			if len(still) == 0 {
				delete(r.owed, org)
				continue
			}
		}
		// An answer that gives headroom can wait for the next report: the prepared cap covers it.
		// One that takes headroom away has lowered the cap already; the rest of it is owed and
		// installed at the start of every round.
		if takesAway(byOrg[org], answers[org]) {
			r.leaveOut(org, "revocation_busy")
			continue
		}
		r.leaveOut(org, "grant_busy")
	}
	return failed
}

// takesAway reports an answer that leaves the org less than it could still use: no grant
// (unknown_org), a resync (stale, installed as no grant), or a ceiling below the last one, which
// would count again soon.
func takesAway(report storageReport, result storageResult) bool {
	return result.Result != "ok" || *result.CeilingBytes < max(report.ceiling, report.granted)
}

// lowerCap makes an answer that takes headroom away count at once, although a save holds its org's
// writer key: it lowers the stored cap to what the answer leaves, in one atomic statement without
// that key. The quota check reads the cap in each growth transaction, so growth stops with the next
// check, and a restart keeps it. It is safe without the key: it only ever lowers (a resync also
// ends the last answer), only while the answered report is the latest, and saves never lock
// org_pool rows. A row held outside the protocol is not waited for past busyWait; payOwed tries again.
func (r *Reporter) lowerCap(ctx context.Context, report storageReport, result storageResult) error {
	var ceiling, resync int64
	switch result.Result {
	case "ok":
		ceiling = *result.CeilingBytes
	case "stale":
		resync = 1
	}
	ctx, cancel := context.WithTimeout(storage.AtomicWrite(ctx), busyWait)
	defer cancel()
	_, err := r.DB.ExecContext(ctx, `UPDATE org_pool SET ceiling_bytes=CASE WHEN ceiling_bytes>?1 THEN ?1 ELSE ceiling_bytes END,granted_bytes=CASE WHEN granted_bytes>?1 THEN ?1 ELSE granted_bytes END,
 granted_at=CASE WHEN ?4=1 THEN 0 ELSE granted_at END WHERE org_id=?2 AND seq=?3 AND (ceiling_bytes>?1 OR granted_bytes>?1 OR (?4=1 AND granted_at<>0))`, ceiling, report.OrgID, report.Seq, resync)
	if storage.WriteBusy(err) {
		return nil
	}
	return err
}

// askAgain makes orgs that KyIdentity's feed says have changed, and that serve, report at once. The
// answers from before may be to the org as it was: to a stopped one KyIdentity names what the report
// reserved (at most flightBytes over the charge) and no more, which would read as full. An answer like
// that is no longer the last one (granted_seq): what it covers still fits, more than that waits. An
// answer still on its way is dropped by the new seq, which is never sent.
func askAgain(ctx context.Context, tx *sql.Tx, orgs []string) error {
	in, args := inList(orgs)
	_, err := tx.ExecContext(ctx, `UPDATE org_pool SET seq=seq+1,attempted_at='',granted_seq=CASE WHEN granted_bytes<=reported_bytes+? THEN 0 ELSE granted_seq END WHERE org_id IN `+in, append([]any{flightBytes}, args...)...)
	return err
}

func (r *Reporter) owe(report storageReport, result storageResult, sent time.Time) {
	if r.owed == nil {
		r.owed = map[string]owedAnswer{}
	}
	r.owed[report.OrgID] = owedAnswer{report, result, sent}
}

// payOwed installs the answers owed from earlier rounds, each in its own transaction and without
// waiting for a busy key. One whose org reported again since is stale there, and the seq predicate
// leaves it out; either way it is no longer owed. One still busy, or that failed, stays owed for the
// next round and keeps no other from its turn.
func (r *Reporter) payOwed(ctx context.Context) error {
	var failed error
	for _, org := range slices.Sorted(maps.Keys(r.owed)) {
		owed := r.owed[org]
		busy, err := r.install(ctx, []string{org}, map[string]storageReport{org: owed.report}, map[string]storageResult{org: owed.result}, owed.sent, 0)
		if err != nil {
			failed = errors.Join(failed, err)
			continue
		}
		if len(busy) > 0 {
			failed = errors.Join(failed, r.lowerCap(ctx, owed.report, owed.result))
			r.leaveOut(org, "revocation_busy")
			continue
		}
		delete(r.owed, org)
	}
	return failed
}

// txLimit is the whole life of one writer transaction: a single org's wait, or batchTxLimit.
func txLimit(wait time.Duration) time.Duration {
	if wait > 0 {
		return wait
	}
	return batchTxLimit
}

// install stores KyIdentity's answers for the orgs it can lock (beginOrgs) in one transaction and
// returns the busy ones.
func (r *Reporter) install(ctx context.Context, all []string, byOrg map[string]storageReport, answers map[string]storageResult, sent time.Time, wait time.Duration) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, txLimit(wait))
	defer cancel()
	tx, orgs, busy, err := r.beginOrgs(ctx, all, wait)
	if err != nil || len(orgs) == 0 {
		return busy, err
	}
	defer tx.Rollback()
	reports, results := make([]storageReport, len(orgs)), make([]storageResult, len(orgs))
	for i, org := range orgs {
		reports[i], results[i] = byOrg[org], answers[org]
	}
	err = r.installHeld(ctx, tx, reports, results, sent)
	if err == nil {
		err = tx.Commit()
	}
	if storage.WriteBusy(err) {
		return all, nil
	}
	return busy, err
}

func (r *Reporter) installHeld(ctx context.Context, tx *sql.Tx, reports []storageReport, results []storageResult, sent time.Time) error {
	pg := storage.IsPostgres(r.DB)
	now := r.clock()
	// One UPDATE installs every answer; the org_id/seq predicate keeps a stale answer from
	// reopening headroom.
	values, args := make([]string, len(reports)), make([]any, 0, 10*len(reports))
	untils := make(map[string]time.Time, len(reports))
	for i, res := range results {
		// reported_bytes is the true charge, so the flight reservation alone never looks like a drop.
		seq, used, ceiling, expiry, pool, orgUsed := reports[i].Seq, reports[i].charged, int64(0), "", int64(0), int64(0)
		// How long ago the report was sent; -1 for an answer that says nothing about later: a resync,
		// or one to a stopped org, whose next report asks for room again.
		ago := int64(max(0, now.Sub(sent)+time.Second-1) / time.Second)
		if res.Result == "stale" || reports[i].WantBytes == 0 {
			ago = -1
		}
		if res.Result == "ok" {
			until := sent.Add(time.Duration(*res.TTLSeconds) * time.Second)
			untils[res.OrgID] = until
			ceiling, expiry = *res.CeilingBytes, until.UTC().Format(time.RFC3339Nano)
			pool, orgUsed = *res.PoolBytes, *res.OrgUsedBytes
		}
		if res.Result == "stale" {
			seq = *res.Seq
			used = -1
		} // resync, then send a fresh report; never extend an old grant
		values[i] = "SELECT CAST(? AS TEXT) AS rorg,CAST(? AS BIGINT) AS rold,CAST(? AS BIGINT) AS rseq,CAST(? AS BIGINT) AS rused,CAST(? AS BIGINT) AS rceiling,CAST(? AS TEXT) AS rexpires,CAST(? AS BIGINT) AS rpool,CAST(? AS BIGINT) AS rorgused,CAST(? AS BIGINT) AS rover,CAST(? AS BIGINT) AS rago"
		args = append(args, res.OrgID, reports[i].Seq, seq, used, ceiling, expiry, pool, orgUsed, res.OverSince, ago)
	}
	rows, err := tx.QueryContext(ctx, `UPDATE org_pool SET seq=v.rseq,answered_seq=v.rseq,reported_bytes=v.rused,ceiling_bytes=v.rceiling,expires_at=v.rexpires,pool_bytes=v.rpool,org_used_bytes=v.rorgused,over_since=v.rover,
 granted_bytes=v.rceiling,granted_seq=v.rseq,granted_at=CASE WHEN v.rago<0 THEN 0 ELSE unixepoch()-v.rago END
 FROM (`+strings.Join(values, " UNION ALL ")+`) v WHERE org_id=v.rorg AND seq=v.rold RETURNING org_id`, args...)
	if err != nil {
		return err
	}
	var granted []string
	for rows.Next() {
		var org string
		if err := rows.Scan(&org); err != nil {
			rows.Close()
			return err
		}
		if _, ok := untils[org]; ok {
			granted = append(granted, org)
		}
	}
	if err := rowsErr(rows); err != nil {
		return err
	}
	// UPDATE org_pool fires org_pool_report_dirty (resetting report_after=0). For each accepted
	// grant, set the next report_after in the same transaction so the next 1s tick does not re-run
	// prepare() under OrgWrite.
	if !pg || len(granted) == 0 {
		return nil
	}
	states, err := r.readPoolStates(ctx, tx, granted, now)
	if err != nil {
		return err
	}
	byOrg := make(map[string]storageReport, len(reports))
	for _, rep := range reports {
		byOrg[rep.OrgID] = rep
	}
	var later []reportAfter
	for _, org := range granted {
		st, ok := states[org]
		if !ok {
			continue // removed meanwhile: nothing left to schedule
		}
		rep := byOrg[org]
		if next := nextReportAfter(st.serving, false, st.used, rep.charged, st.grant.Ceiling, untils[org], rep.attempted, now); next != 0 {
			later = append(later, reportAfter{org, next, st.nextExpiry})
		}
	}
	return setReportAfter(ctx, tx, later)
}

func loopback(host string) bool { ip := net.ParseIP(host); return ip != nil && ip.IsLoopback() }
