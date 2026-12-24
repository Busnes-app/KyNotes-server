package storage

import (
	"context"
	"database/sql"
	"strings"
	"time"
)

type rowQuerier interface {
	QueryRow(query string, args ...any) *sql.Row
}

// ChargedBytes sums what the containers in scope (a query of ?1=key) hold or have reserved:
// every page version and conflict, live comments and attachments, live pending uploads (bar
// skip) at their declared size, and each kept preview blob once. Notebook deletion tombstones
// its attachments and cancels pending uploads. Older late uploads that are still live remain
// charged until reclaimed, even when their notebook is deleted. A preview names its blob by org
// and digest: the same ciphertext in two orgs is two blobs (N8).
func ChargedBytes(q rowQuerier, scope, key, skip string) (int64, error) {
	return chargedBytesAt(q, scope, key, skip, time.Now())
}

func chargedBytesAt(q rowQuerier, scope, key, skip string, at time.Time) (int64, error) {
	var used int64
	err := q.QueryRow(`SELECT `+chargedSQL(scope, "?2", "?3"), key, at.UTC().Format(time.RFC3339), skip).Scan(&used)
	return used, err
}

// chargedSQL is ChargedBytes as an SQL expression: scope selects the container IDs, cutoff and
// skip are SQL for the pending-upload cutoff and the upload session to leave out.
func chargedSQL(scope, cutoff, skip string) string {
	return `(SELECT COALESCE(SUM(v.ciphertext_bytes),0) FROM object_versions v JOIN objects o ON o.id=v.object_id WHERE o.container_id IN (` + scope + `))
+(SELECT COALESCE(SUM(ciphertext_bytes),0) FROM conflicts WHERE container_id IN (` + scope + `))
+(SELECT COALESCE(SUM(length(body_ciphertext)),0) FROM comments WHERE deleted_at='' AND container_id IN (` + scope + `))
+(SELECT COALESCE(SUM(ciphertext_bytes),0) FROM attachments WHERE deleted_at='' AND container_id IN (` + scope + `))
+(SELECT COALESCE(SUM(declared_bytes),0) FROM upload_sessions WHERE status='pending' AND expires_at>` + cutoff + ` AND id<>` + skip + ` AND container_id IN (` + scope + `))
+(SELECT COALESCE(SUM(b.size_bytes),0) FROM blobs b WHERE (b.org_id,b.digest) IN (SELECT s.org_id,s.finalized_digest FROM upload_sessions s WHERE s.kind='preview' AND s.finalized_digest<>'' AND s.container_id IN (SELECT id FROM containers WHERE deleted_at='') AND s.container_id IN (` + scope + `)))`
}

// orgChargedSQL is OrgChargedBytesAt as an SQL expression of org (a column or placeholder), with
// cutoff and skip as in chargedSQL. PostgreSQL reads the trigger-kept org_usage counter.
func orgChargedSQL(pg bool, org, cutoff, skip string) string {
	links := `+(SELECT COALESCE(SUM(length(ciphertext)),0) FROM sealed_share_links WHERE org_id=` + org + ` AND revoked_at='' AND expires_at>` + cutoff + `)`
	if !pg {
		return chargedSQL(`SELECT id FROM containers WHERE org_id=`+org, cutoff, skip) + links
	}
	return `COALESCE((SELECT bytes FROM org_usage WHERE org_id=` + org + `),0)
 +(SELECT COALESCE(SUM(declared_bytes),0) FROM upload_sessions WHERE org_id=` + org + ` AND status='pending' AND expires_at>` + cutoff + ` AND id<>` + skip + `)
 +(SELECT COALESCE(SUM(b.size_bytes),0) FROM blobs b WHERE b.org_id=` + org + ` AND b.digest IN
   (SELECT s.finalized_digest FROM upload_sessions s JOIN containers c ON c.id=s.container_id WHERE s.org_id=` + org + ` AND s.kind='preview' AND s.finalized_digest<>'' AND c.deleted_at=''))` + links
}

// OrgChargedBytes is the org's figure for its storage pool (tenancy N10): its notebooks'
// charged bytes plus its live sealed share links.
func OrgChargedBytes(db *sql.DB, q rowQuerier, org, skip string) (int64, error) {
	return OrgChargedBytesAt(db, q, org, skip, time.Now())
}

// OrgChargedBytesAt uses the same cutoff for every time-limited charge in a snapshot.
func OrgChargedBytesAt(db *sql.DB, q rowQuerier, org, skip string, at time.Time) (int64, error) {
	var used int64
	err := q.QueryRow(`SELECT `+orgChargedSQL(IsPostgres(db), "?1", "?2", "?3"), org, at.UTC().Format(time.RFC3339), skip).Scan(&used)
	return used, err
}

// OrgsChargedBytesAt is OrgChargedBytesAt for several orgs in one statement (none skipped), for
// the storage reporter. Orgs absent from the orgs table are absent from the result.
func OrgsChargedBytesAt(ctx context.Context, db *sql.DB, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, orgs []string, at time.Time) (map[string]int64, error) {
	if len(orgs) == 0 {
		return map[string]int64{}, nil
	}
	args := make([]any, 0, len(orgs)+1)
	args = append(args, at.UTC().Format(time.RFC3339))
	for _, org := range orgs {
		args = append(args, org)
	}
	rows, err := q.QueryContext(ctx, `SELECT charged_org.id,`+clampedCharge(IsPostgres(db), orgChargedSQL(IsPostgres(db), "charged_org.id", "?1", "''"))+
		` FROM orgs charged_org WHERE charged_org.id IN (?`+strings.Repeat(",?", len(orgs)-1)+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	used := make(map[string]int64, len(orgs))
	for rows.Next() {
		var org string
		var n int64
		if err := rows.Scan(&org, &n); err != nil {
			return nil, err
		}
		used[org] = n
	}
	return used, rows.Err()
}

// clampedCharge reads one org's charge as at most math.MaxInt64, decided per org in SQL, so a sum
// past int64 (corrupt or hostile reservations) leaves only that org outside every limit instead of
// failing the whole statement. PostgreSQL sums bigints as numeric and clamps it. SQLite's SUM
// raises on overflow, so TOTAL (a float that never overflows) decides first, and the exact
// integer sum runs only when it cannot overflow.
func clampedCharge(pg bool, expr string) string {
	const maxInt64 = "9223372036854775807"
	if pg {
		return `LEAST(` + expr + `,` + maxInt64 + `)`
	}
	return `CASE WHEN ` + strings.ReplaceAll(expr, "SUM(", "TOTAL(") + ` >= 4611686018427387904.0 THEN ` + maxInt64 + ` ELSE ` + expr + ` END`
}

// PoolRefuses reports whether n more bytes would leave the org's pool grant (tenancy N10, owner
// decision 14): in multi mode a write that adds bytes passes only while the org's charged bytes
// plus n are at most the ceiling KyIdentity last answered, for 24 hours after the report it
// answered (PoolGrant). Where that can't be told now, the error is a PoolWait, not a full pool.
// Single mode, and a write that adds nothing, always pass.
func PoolRefuses(db *sql.DB, q rowQuerier, org, skip string, n int64) (bool, error) {
	return poolRefuses(db, q, org, skip, n, -1)
}

// PoolRefusesWithUsage is PoolRefuses when the caller already computed OrgChargedBytes(db, q, org, skip).
func PoolRefusesWithUsage(db *sql.DB, q rowQuerier, org, skip string, n, used int64) (bool, error) {
	return poolRefuses(db, q, org, skip, n, used)
}

func poolRefuses(db *sql.DB, q rowQuerier, org, skip string, n, used int64) (bool, error) {
	tenancy, err := tenancyOfWithDB(db, q)
	if err != nil || !tenancy.Multi() || n <= 0 {
		return false, err
	}
	// Finalization replaces a live reservation. It adds no bytes up to that reservation,
	// even if the grant expired while chunks were being sent.
	if skip != "" {
		var reserved int64
		if err := q.QueryRow(`SELECT COALESCE(SUM(declared_bytes),0) FROM upload_sessions WHERE id=? AND org_id=? AND status='pending' AND expires_at>?`, skip, org, time.Now().UTC().Format(time.RFC3339)).Scan(&reserved); err != nil {
			return false, err
		}
		if n <= reserved {
			return false, nil
		}
	}
	var g PoolGrant
	err = q.QueryRow(`SELECT ceiling_bytes,expires_at,seq,answered_seq,granted_bytes,granted_at,granted_seq,sent_at,attempted_at,unixepoch() FROM org_pool WHERE org_id=?`, org).
		Scan(&g.Ceiling, &g.Expires, &g.Seq, &g.AnsweredSeq, &g.Granted, &g.GrantedAt, &g.GrantedSeq, &g.SentAt, &g.Attempted, &g.Now)
	if err == sql.ErrNoRows {
		return true, poolSoon
	}
	if err != nil {
		return false, err
	}
	if _, err := g.Last(time.Now()); err != nil {
		return true, err // before the sums below
	}
	if used < 0 {
		used, err = OrgChargedBytes(db, q, org, skip)
		if err != nil {
			return false, err
		}
	}
	return g.refuses(used, n, time.Now())
}

// PoolGrantOutage is how long the last answered ceiling counts while KyIdentity answers no newer
// report: 24 hours after that report was sent, in every suite app (owner decision, 2026-12-22).
const PoolGrantOutage = 24 * time.Hour

const (
	// poolMaxAhead is how far ahead of the database's clock an answer may be dated, as orgFeedMaxAhead.
	poolMaxAhead = 5 * time.Minute
	// poolAnswerWait is how long a report may wait for its answer; longer than its request can take.
	poolAnswerWait = 30 * time.Second
	// poolSkew is how far ahead another server's clock may be for its attempted_at to count.
	poolSkew = 5 * time.Second
)

// PoolWait refuses growth for now, not for good: KyIdentity's answer is on its way, or it has
// answered none for a day. The client keeps what it wanted to store and asks again.
type PoolWait struct{ RetryAfter time.Duration }

func (PoolWait) Error() string { return "the organisation's storage grant is not known right now" }

var (
	poolSoon   = PoolWait{5 * time.Second} // an answer is due: reports go out each minute at the latest
	poolOutage = PoolWait{5 * time.Minute}
)

// PoolGrant is an org_pool row: what KyIdentity last answered, and the report that may be out.
type PoolGrant struct {
	Ceiling          int64  // what may grow until the latest report is answered
	Expires          string // of the answer Ceiling came from
	Seq, AnsweredSeq int64
	// The last answer (migration 0046), with the database's unix seconds.
	Granted, GrantedAt, GrantedSeq, SentAt, Now int64
	Attempted                                   string // the latest report by its server's clock; all that a server from before 0046 fills
}

// Last is the ceiling KyIdentity last answered, or a PoolWait where none counts now.
func (g PoolGrant) Last(now time.Time) (int64, error) {
	if g.GrantedSeq == 0 || g.GrantedSeq != g.AnsweredSeq { // never, to a server from before migration 0046, or before the org changed (orgsync.askAgain)
		if until, err := time.Parse(time.RFC3339Nano, g.Expires); err != nil || !now.Before(until) {
			return 0, poolSoon
		}
		return g.Ceiling, nil
	}
	switch {
	case g.GrantedAt == 0: // a resync, or an answer to an org that was stopped then
		return 0, poolSoon
	case g.GrantedAt > g.Now+int64(poolMaxAhead/time.Second), g.Now-g.GrantedAt >= int64(PoolGrantOutage/time.Second):
		return 0, poolOutage
	}
	return g.Granted, nil
}

// refuses is PoolRefuses for an org charged used bytes. A report on its way may have changed the grant
// already, so until its answer, or poolAnswerWait, growth stays within what the report reserved.
func (g PoolGrant) refuses(used, n int64, now time.Time) (bool, error) {
	last, err := g.Last(now)
	if err != nil {
		return true, err
	}
	past := func(ceiling int64) bool { return n > ceiling || used > ceiling-n }
	unanswered := g.Seq != g.AnsweredSeq
	sent := g.SentAt
	if at, err := time.Parse(time.RFC3339Nano, g.Attempted); err == nil && at.Before(now.Add(poolSkew)) {
		sent = max(sent, at.Unix())
	}
	switch {
	case past(last) && unanswered && g.GrantedSeq != g.AnsweredSeq: // last is only the reservation
		return true, poolSoon
	case past(last):
		return true, nil
	case unanswered && sent > g.Now-int64(poolAnswerWait/time.Second) && past(g.Ceiling):
		return true, poolSoon
	}
	return false, nil
}
