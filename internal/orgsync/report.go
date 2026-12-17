package orgsync

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

const (
	reportBatch  = 250 // below both the 500-report and 64 KiB wire limits, even at maximum integers
	minWant      = 256 << 20
	maxPoolBytes = 1 << 53
	// flightBytes bounds the growth a report reserves for its own round trip (see prepare).
	flightBytes = 64 << 20
)

// Reporter renews org grants on the elected worker. Call each second: ordinary changes report
// at most once per minute; half-consumed grants and lower usage report at the next call.
type Reporter struct {
	DB          *sql.DB
	Dir         suitedir.Client
	now         func() time.Time
	reconcileAt time.Time
}

type storageReport struct {
	OrgID     string `json:"org_id"`
	UsedBytes int64  `json:"used_bytes"`
	Seq       int64  `json:"seq"`
	WantBytes int64  `json:"want_bytes"`
	charged   int64  // UsedBytes less the flight reservation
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

func (r *Reporter) Report(ctx context.Context) error {
	tenancy, err := storage.TenancyOfContext(ctx, r.DB)
	if err != nil || !tenancy.Multi() {
		return err
	}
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
	var batch []storageReport
	for _, org := range orgs {
		report, due, err := r.prepare(ctx, org)
		if err != nil {
			return err
		}
		if !due {
			continue
		}
		batch = append(batch, report)
		if len(batch) == reportBatch {
			if err := r.send(ctx, batch); err != nil {
				return err
			}
			batch = nil
		}
	}
	if len(batch) > 0 {
		return r.send(ctx, batch)
	}
	return nil
}

// prepare snapshots usage and caps growth in one short writer transaction. KyIdentity replaces
// the old grant on receipt with used_bytes plus new headroom, which may be none, and frees the
// rest for other apps. Invariant: charged bytes never pass what KyIdentity holds for this app.
// So the report reserves a flight allowance inside the old grant (used_bytes = charged + flight),
// and until an answer, growth is capped at that figure and at the old grant's expiry. Both the
// old grant and any new one cover the cap, so a save during the round trip, or after a lost
// answer, still passes, and an expired grant still refuses.
func (r *Reporter) prepare(ctx context.Context, org string) (storageReport, bool, error) {
	rep := storageReport{OrgID: org}
	tx, err := r.DB.BeginTx(storage.OrgWrite(ctx, org), nil)
	if err != nil {
		return rep, false, err
	}
	defer tx.Rollback()
	pg := storage.IsPostgres(r.DB)
	var reported, ceiling, pool int64
	var expires, attempted string
	err = tx.QueryRowContext(ctx, `SELECT reported_bytes,ceiling_bytes,pool_bytes,expires_at,attempted_at FROM org_pool WHERE org_id=?`, org).Scan(&reported, &ceiling, &pool, &expires, &attempted)
	fresh := errors.Is(err, sql.ErrNoRows)
	if err != nil && !fresh {
		return rep, false, err
	}
	var serving bool
	if err := tx.QueryRowContext(ctx, `SELECT status='active' AND enabled=1 FROM orgs WHERE id=?`, org).Scan(&serving); err != nil {
		return rep, false, err
	}
	now := r.clock()
	used, err := storage.OrgChargedBytesAt(r.DB, tx, org, "", now)
	if err != nil {
		return rep, false, err
	}
	if used < 0 || used > maxPoolBytes {
		return rep, false, errors.New("storage pool: usage outside wire limit")
	}
	until, _ := time.Parse(time.RFC3339Nano, expires)
	tried, _ := time.Parse(time.RFC3339Nano, attempted)
	var next int64
	if !fresh {
		next = nextReportAfter(serving, used, reported, ceiling, until, tried, now)
	}
	if next != 0 {
		if !pg {
			return rep, false, nil
		}
		return rep, false, deferReport(ctx, tx, org, now, next)
	}
	if pg {
		// Nontransactional sequence survives rollback. N3 serializes allocation and resync, including
		// after a restored database has received a higher seq in a stale response.
		if err := tx.QueryRowContext(ctx, `SELECT nextval('org_storage_report_seq')`).Scan(&rep.Seq); err != nil {
			return rep, false, err
		}
		var last int64
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq),0) FROM org_pool`).Scan(&last); err != nil {
			return rep, false, err
		}
		if rep.Seq <= last {
			if last == int64(^uint64(0)>>1) {
				return rep, false, errors.New("storage pool: sequence exhausted")
			}
			if err := tx.QueryRowContext(ctx, `SELECT setval('org_storage_report_seq',?)`, last+1).Scan(&rep.Seq); err != nil {
				return rep, false, err
			}
		}
	} else {
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq),0)+1 FROM org_pool`).Scan(&rep.Seq); err != nil {
			return rep, false, err
		}
	}
	var flight int64
	if serving && ceiling > used && now.Before(until) {
		flight = min(ceiling-used, flightBytes)
	}
	rep.UsedBytes, rep.charged, rep.attempted = used+flight, used, now
	if serving {
		rep.WantBytes = max(minWant, pool/10)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO org_pool(org_id,seq,attempted_at) VALUES(?,?,?) ON CONFLICT(org_id) DO UPDATE SET seq=excluded.seq,attempted_at=excluded.attempted_at,ceiling_bytes=?`, org, rep.Seq, now.UTC().Format(time.RFC3339Nano), min(ceiling, rep.UsedBytes))
	if err != nil {
		return rep, false, err
	}
	return rep, true, tx.Commit()
}

func nextReportAfter(serving bool, used, reported, ceiling int64, until, tried, now time.Time) int64 {
	retryAt, renewAt := tried.Add(time.Minute), until.Add(-450*time.Second)
	halfSpent := ceiling > reported && used > reported && used-reported >= (ceiling-reported+1)/2
	switch {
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

// The org writer lock covers both the usage snapshot and the new hint. Expiry can
// change the charge without a write, so wake for the next live reservation or link.
func updateReportAfter(ctx context.Context, tx *sql.Tx, org string, now time.Time, next int64) error {
	cutoff := now.UTC().Format(time.RFC3339)
	var expiry sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT LEAST(
	 (SELECT MIN(expires_at) FROM upload_sessions WHERE org_id=? AND status='pending' AND expires_at>?),
	 (SELECT MIN(expires_at) FROM sealed_share_links WHERE org_id=? AND revoked_at='' AND expires_at>?))`, org, cutoff, org, cutoff).Scan(&expiry); err != nil {
		return err
	}
	if at, err := time.Parse(time.RFC3339Nano, expiry.String); err == nil {
		next = min(next, at.UnixMicro())
	}
	_, err := tx.ExecContext(ctx, `UPDATE org_usage SET report_after=?1 WHERE org_id=?2 AND report_after<>?1`, next, org)
	return err
}

func deferReport(ctx context.Context, tx *sql.Tx, org string, now time.Time, next int64) error {
	if err := updateReportAfter(ctx, tx, org, now, next); err != nil {
		return err
	}
	return tx.Commit()
}

var errAnswer = errors.New("storage pool: the answer does not match the reports")

func (r *Reporter) send(ctx context.Context, reports []storageReport) error {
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
	orgs := make([]string, len(reports))
	for i, report := range reports {
		orgs[i] = report.OrgID
	}
	tx, err := r.DB.BeginTx(storage.OrgWrite(ctx, orgs...), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	pg := storage.IsPostgres(r.DB)
	now := r.clock()
	for i, res := range answer.Results {
		// reported_bytes is the true charge, so the flight reservation alone never looks like a drop.
		seq, used, ceiling, expiry, pool, orgUsed := reports[i].Seq, reports[i].charged, int64(0), "", int64(0), int64(0)
		var until time.Time
		if res.Result == "ok" {
			until = sent.Add(time.Duration(*res.TTLSeconds) * time.Second)
			ceiling, expiry = *res.CeilingBytes, until.UTC().Format(time.RFC3339Nano)
			pool, orgUsed = *res.PoolBytes, *res.OrgUsedBytes
		}
		if res.Result == "stale" {
			seq = *res.Seq
			used = -1
		} // resync, then send a fresh report; never extend an old grant
		execRes, err := tx.ExecContext(ctx, `UPDATE org_pool SET seq=?,reported_bytes=?,ceiling_bytes=?,expires_at=?,pool_bytes=?,org_used_bytes=?,over_since=? WHERE org_id=? AND seq=?`, seq, used, ceiling, expiry, pool, orgUsed, res.OverSince, res.OrgID, reports[i].Seq)
		if err != nil {
			return err
		}
		// UPDATE org_pool fires org_pool_report_dirty (resetting report_after=0). For an accepted
		// grant, set the next report_after in the same transaction so the next 1s tick does not
		// re-run prepare() + deferReport() under OrgWrite.
		if pg && res.Result == "ok" {
			if n, _ := execRes.RowsAffected(); n == 1 {
				var serving bool
				if err := tx.QueryRowContext(ctx, `SELECT status='active' AND enabled=1 FROM orgs WHERE id=?`, res.OrgID).Scan(&serving); err != nil {
					return err
				}
				curUsed, err := storage.OrgChargedBytesAt(r.DB, tx, res.OrgID, "", now)
				if err != nil {
					return err
				}
				if next := nextReportAfter(serving, curUsed, used, ceiling, until, reports[i].attempted, now); next != 0 {
					if err := updateReportAfter(ctx, tx, res.OrgID, now, next); err != nil {
						return err
					}
				}
			}
		}
	}
	return tx.Commit()
}

func loopback(host string) bool { ip := net.ParseIP(host); return ip != nil && ip.IsLoopback() }
