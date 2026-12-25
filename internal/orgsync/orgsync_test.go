package orgsync

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

type fakeDirectory struct {
	orgs  []suitedir.Org
	calls []int64
	err   error
}

func (f *fakeDirectory) list(_ context.Context, since int64) ([]suitedir.Org, int64, error) {
	f.calls = append(f.calls, since)
	if f.err != nil {
		return nil, 0, f.err
	}
	var out []suitedir.Org
	next := since
	for _, o := range f.orgs {
		if o.Revision > since {
			out = append(out, o)
			next = max(next, o.Revision)
		}
	}
	return out, next, nil
}

func open(t *testing.T) *storage.Store {
	t.Helper()
	s, err := storage.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func orgState(t *testing.T, s *storage.Store, id string) string {
	t.Helper()
	var status, region string
	var revision, enabled int64
	if err := s.DB().QueryRow(`SELECT status,revision,enabled,home_region FROM orgs WHERE id=?`, id).Scan(&status, &revision, &enabled, &region); err != nil {
		return "absent"
	}
	return status + "/" + region + "/" + map[int64]string{0: "off", 1: "on"}[enabled] + "/" + string(rune('0'+revision))
}

// The mirror follows KyIdentity's listing by revision, never backwards, from the stored cursor,
// and a failed poll changes nothing.
func TestPollMirrorsOrgsByRevision(t *testing.T) {
	s := open(t)
	dir := &fakeDirectory{orgs: []suitedir.Org{{ID: "org_a", Status: "active", Revision: 1, HomeRegion: "eu", Enabled: true}, {ID: "org_b", Status: "suspended", Revision: 2, HomeRegion: "eu"}}}
	p := New(s.DB(), dir.list)
	if err := p.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if a, b := orgState(t, s, "org_a"), orgState(t, s, "org_b"); a != "active/eu/on/1" || b != "suspended/eu/off/2" {
		t.Fatalf("after the first poll: %s %s", a, b)
	}
	dir.orgs = append(dir.orgs, suitedir.Org{ID: "org_a", Status: "deletion_scheduled", Revision: 3, HomeRegion: "eu", Enabled: true})
	if err := p.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := orgState(t, s, "org_a"); got != "deletion_scheduled/eu/on/3" {
		t.Fatalf("after the change: %s", got)
	}
	if dir.calls[1] != 2 {
		t.Fatalf("the second poll asked since %d, want the stored cursor 2", dir.calls[1])
	}
	// A stale listing (an older revision) never moves an org back.
	dir.orgs = []suitedir.Org{{ID: "org_a", Status: "active", Revision: 4, HomeRegion: "eu", Enabled: true}}
	if _, err := s.DB().Exec(`UPDATE orgs SET revision=9 WHERE id='org_a'`); err != nil {
		t.Fatal(err)
	}
	if err := p.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := orgState(t, s, "org_a"); got != "deletion_scheduled/eu/on/9" {
		t.Fatalf("an older revision moved the mirror: %s", got)
	}
	dir.err = errors.New("unreachable")
	if err := p.Poll(context.Background()); err == nil {
		t.Fatal("a failed poll reported success")
	}
	if got := orgState(t, s, "org_b"); got != "suspended/eu/off/2" {
		t.Fatalf("a failed poll changed the mirror: %s", got)
	}
}

// Sign-in's wait: an unmirrored org triggers one poll, and an ID KyIdentity does not list
// triggers at most one poll every ten seconds.
func TestAwaitPollsOnceForAnUnknownOrg(t *testing.T) {
	s := open(t)
	dir := &fakeDirectory{orgs: []suitedir.Org{{ID: "org_new", Status: "active", Revision: 1, HomeRegion: "eu", Enabled: true}}}
	p := New(s.DB(), dir.list)
	clock := time.Unix(1_800_000_000, 0)
	p.now = func() time.Time { return clock }
	if ok, err := p.Await(context.Background(), "org_new"); err != nil || !ok {
		t.Fatalf("listed org: %v %v", ok, err)
	}
	if ok, _ := p.Await(context.Background(), "org_new"); !ok || len(dir.calls) != 1 {
		t.Fatalf("a mirrored org polled again: %d polls", len(dir.calls))
	}
	for range 3 {
		if ok, err := p.Await(context.Background(), "org_forged"); ok || err != nil {
			t.Fatalf("unlisted org: %v %v", ok, err)
		}
	}
	if len(dir.calls) != 2 {
		t.Fatalf("an unknown org polled %d times in ten seconds, want once", len(dir.calls)-1)
	}
	clock = clock.Add(11 * time.Second)
	_, _ = p.Await(context.Background(), "org_forged")
	if len(dir.calls) != 3 {
		t.Fatalf("after ten seconds: %d polls, want 3", len(dir.calls))
	}
}

// A sign-in's wait ends at its own deadline even while another poll holds the slot.
func TestAwaitGivesUpAtItsDeadlineBehindASlowPoll(t *testing.T) {
	s := open(t)
	release := make(chan struct{})
	started := make(chan struct{})
	p := New(s.DB(), func(ctx context.Context, since int64) ([]suitedir.Org, int64, error) {
		close(started)
		<-release
		return nil, since, nil
	})
	done := make(chan error, 1)
	go func() { done <- p.Poll(context.Background()) }()
	<-started
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	begun := time.Now()
	ok, err := p.Await(ctx, "org_new")
	if ok || err != nil || time.Since(begun) > time.Second {
		t.Fatalf("Await behind a held poll: %v %v after %s", ok, err, time.Since(begun))
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// A poll that stops an org audits it once and keeps its sessions; a later listing of the same state
// changes nothing more. Only a deletion ends them, and the push subscriptions with them, audited once too.
func TestPollEndsOnlyADeletedOrgsSessions(t *testing.T) {
	s := open(t)
	for _, q := range []string{
		`UPDATE server_settings SET value='multi' WHERE key='tenancy_mode'`,
		`INSERT INTO server_settings(key,value,updated_at) VALUES('region','eu','t'),('cell:eu','','t'),('staff_org_id','org_staff','t')`,
		`INSERT INTO orgs(id,status,revision,home_region) VALUES('org_a','active',1,'eu'),('org_staff','active',1,'eu')`,
		`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,created_at,updated_at,org_id) VALUES('usr_a','a','x','x',1,'t','t','org_a')`,
		`INSERT INTO sessions(id,user_id,token_hash,csrf_hash,created_at,expires_at,hard_expires_at) VALUES('ses_a','usr_a','h','c','t','2099-01-01T00:00:00Z','2099-01-01T00:00:00Z')`,
		`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,created_at,updated_at,org_id) VALUES('usr_staff','staff','x','x',1,'t','t','org_staff')`,
		`INSERT INTO web_push_subscriptions(id,user_id,endpoint,created_at,ends_at) VALUES('wps_a','usr_a','a','t','2099-01-01T00:00:00Z'),('wps_staff','usr_staff','staff','t','2099-01-01T00:00:00Z')`,
	} {
		if _, err := s.DB().Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	dir := &fakeDirectory{orgs: []suitedir.Org{{ID: "org_a", Status: "suspended", Revision: 2, HomeRegion: "eu", Enabled: true}}}
	p := New(s.DB(), dir.list)
	count := func(q string) int {
		var n int
		if err := s.DB().QueryRow(q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	twice := func() {
		t.Helper()
		for range 2 {
			if _, err := s.DB().Exec(`DELETE FROM server_settings WHERE key='org_feed_revision'`); err != nil {
				t.Fatal(err)
			}
			if err := p.Poll(context.Background()); err != nil {
				t.Fatal(err)
			}
		}
	}
	twice()
	if n := count(`SELECT count(*) FROM sessions WHERE user_id='usr_a'`); n != 1 {
		t.Fatalf("%d sessions after the suspension, want the one there was", n)
	}
	if n := count(`SELECT count(*) FROM web_push_subscriptions`); n != 2 {
		t.Fatalf("%d push subscriptions after the suspension, want both", n)
	}
	if n := count(`SELECT count(*) FROM audit_events WHERE event='org.stopped' AND object_id='org_a' AND reason_code='status=suspended,enabled=1' AND org_id IS NULL`); n != 1 {
		t.Fatalf("%d audit rows for the suspension, want exactly 1 platform row", n)
	}
	dir.orgs[0].Status, dir.orgs[0].Revision = "deleted", 3
	twice()
	if n := count(`SELECT count(*) FROM sessions WHERE user_id='usr_a'`); n != 0 {
		t.Fatalf("%d sessions survived the deletion", n)
	}
	if n := count(`SELECT count(*) FROM web_push_subscriptions WHERE user_id='usr_a'`); n != 0 {
		t.Fatalf("%d push subscriptions survived the deletion", n)
	}
	if n := count(`SELECT count(*) FROM web_push_subscriptions WHERE user_id='usr_staff'`); n != 1 {
		t.Fatalf("%d push subscriptions of another org after the deletion, want its one", n)
	}
	if n := count(`SELECT count(*) FROM audit_events WHERE event='org.sessions_ended' AND object_id='org_a' AND reason_code='status=deleted,sessions=1' AND org_id IS NULL`); n != 1 {
		t.Fatalf("%d audit rows for the ended sessions, want exactly 1 platform row", n)
	}
	// Deleted is final, whatever a later entry says; a restored server (stale) asks again.
	state := func() (status string, revision int64) {
		t.Helper()
		if err := s.DB().QueryRow(`SELECT status,revision FROM orgs WHERE id='org_a'`).Scan(&status, &revision); err != nil {
			t.Fatal(err)
		}
		return
	}
	for i, later := range []string{"active", "suspended", "deletion_scheduled"} {
		dir.orgs[0].Status, dir.orgs[0].Revision = later, int64(4+i)
		twice()
		if status, _ := state(); status != "deleted" {
			t.Fatalf("a later %q took the deletion back: %s", later, status)
		}
	}
	dir.orgs[0].Status, dir.orgs[0].Revision = "deleted", 7
	twice()
	if status, revision := state(); status != "deleted" || revision != 7 {
		t.Fatalf("deleted again: %s, revision %d", status, revision)
	}
	if _, err := s.DB().Exec(`UPDATE orgs SET status='stale',revision=0 WHERE id='org_a'`); err != nil {
		t.Fatal(err)
	}
	dir.orgs[0].Status, dir.orgs[0].Revision = "active", 8
	twice()
	if status, _ := state(); status != "active" {
		t.Fatalf("a restored server did not take KyIdentity's answer: %s", status)
	}
}

// Refresh reads the feed after it was asked: never a read that was already running, and callers
// waiting behind one share the next.
func TestRefreshSharesOneLaterRead(t *testing.T) {
	s := open(t)
	started, release := make(chan struct{}, 8), make(chan struct{})
	var reads atomic.Int32
	p := New(s.DB(), func(_ context.Context, since int64) ([]suitedir.Org, int64, error) {
		reads.Add(1)
		started <- struct{}{}
		<-release
		return nil, since, nil
	})
	asked := make(chan struct{}, 99)
	p.now = func() time.Time { defer func() { asked <- struct{}{} }(); return time.Now() }
	done := make(chan error, 9)
	go func() { done <- p.Poll(context.Background()) }()
	<-started
	<-asked // the running poll noted its start
	for range 8 {
		go func() { done <- p.Refresh(context.Background()) }()
	}
	for range 8 {
		<-asked // each call notes when it asked, and waits behind the poll
	}
	close(release)
	for range 9 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if n := reads.Load(); n != 2 {
		t.Fatalf("%d reads, want the running one and one more for all eight", n)
	}
	if err := New(s.DB(), func(context.Context, int64) ([]suitedir.Org, int64, error) { return nil, 0, errors.New("down") }).Refresh(context.Background()); err == nil {
		t.Fatal("a failed read passed for a refresh")
	}
}

// A listing cut short at its page bound is no refresh yet: the org the caller asks about may come
// after it. A list that stops advancing fails instead of going round.
func TestRefreshReadsTheListToItsEnd(t *testing.T) {
	s := open(t)
	orgs := []suitedir.Org{{ID: "org_a", Status: "active", Revision: 1, HomeRegion: "eu", Enabled: true},
		{ID: "org_b", Status: "active", Revision: 2, HomeRegion: "eu", Enabled: true},
		{ID: "org_c", Status: "suspended", Revision: 3, HomeRegion: "eu", Enabled: true}}
	p := New(s.DB(), func(_ context.Context, since int64) ([]suitedir.Org, int64, error) {
		if since == 0 {
			return orgs[:2], 1, nil
		}
		return orgs[since:], 3, nil
	})
	if err := p.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := orgState(t, s, "org_c"); got != "suspended/eu/on/3" {
		t.Fatalf("after a refresh org_c is %q, want suspended", got)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stuck := New(s.DB(), func(_ context.Context, since int64) ([]suitedir.Org, int64, error) {
		return []suitedir.Org{{ID: "org_d", Status: "active", Revision: since + 1, HomeRegion: "eu", Enabled: true}}, since, nil
	})
	if err := stuck.Refresh(ctx); err == nil || ctx.Err() != nil {
		t.Fatalf("a list that does not advance: %v (context %v), want an error at once", err, ctx.Err())
	}
}

// deletion_scheduled keeps the org's sessions, export_only or not.
func TestPollKeepsSessionsForDeletion(t *testing.T) {
	s := open(t)
	for _, q := range []string{
		`UPDATE server_settings SET value='multi' WHERE key='tenancy_mode'`,
		`INSERT INTO server_settings(key,value,updated_at) VALUES('region','eu','t'),('cell:eu','','t'),('staff_org_id','org_staff','t')`,
		`INSERT INTO orgs(id,status,revision,home_region) VALUES('org_a','active',1,'eu')`,
		`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,created_at,updated_at,org_id) VALUES('usr_a','a','x','x',1,'t','t','org_a')`,
		`INSERT INTO sessions(id,user_id,token_hash,csrf_hash,created_at,expires_at,hard_expires_at,export_only) VALUES('ses_plain','usr_a','h1','c','t','2099-01-01T00:00:00Z','2099-01-01T00:00:00Z',0),('ses_export','usr_a','h2','c','t','2099-01-01T00:00:00Z','2099-01-01T00:00:00Z',1)`,
	} {
		if _, err := s.DB().Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	dir := &fakeDirectory{orgs: []suitedir.Org{{ID: "org_a", Status: "deletion_scheduled", Revision: 2, HomeRegion: "eu", Enabled: true}}}
	if err := New(s.DB(), dir.list).Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	var left string
	if err := s.DB().QueryRow(`SELECT CAST(COUNT(*) AS TEXT) FROM sessions WHERE user_id='usr_a'`).Scan(&left); err != nil || left != "2" {
		t.Fatalf("sessions left: %q %v, want both", left, err)
	}
}

// A listing that says the org serves ends its export_only sign-ins, as expired, and nothing else. The org serving
// here is no reason by itself: with a pause not mirrored yet, every new sign-in is export_only.
func TestPollEndsExportSignInsOfAnActiveOrg(t *testing.T) {
	s := open(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.DB().Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`UPDATE server_settings SET value='multi' WHERE key='tenancy_mode'`)
	exec(`INSERT INTO server_settings(key,value,updated_at) VALUES('region','eu','t'),('cell:eu','','t'),('staff_org_id','org_staff','t')`)
	exec(`INSERT INTO orgs(id,status,revision,home_region,export_revision) VALUES('org_a','suspended',3,'eu',3),('org_b','suspended',3,'eu',3)`)
	exec(`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,created_at,updated_at,org_id) VALUES('usr_a','a','x','x',1,'t','t','org_a'),('usr_b','b','x','x',1,'t','t','org_b')`)
	session := func(id, user string, export int) {
		t.Helper()
		exec(`INSERT INTO sessions(id,user_id,token_hash,csrf_hash,created_at,expires_at,hard_expires_at,export_only) VALUES(?,?,?,'c','t','2099-01-01T00:00:00Z','2099-01-01T00:00:00Z',?)`, id, user, id, export)
	}
	session("a_export", "usr_a", 1)
	session("a_plain", "usr_a", 0)
	session("b_export", "usr_b", 1)
	now := time.Now().UTC()
	dir := &fakeDirectory{}
	p := New(s.DB(), dir.list)
	check := func(when, want string, audits int) {
		t.Helper()
		if err := p.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
		rows, err := s.DB().Query(`SELECT id,expires_at,revoked_at FROM sessions ORDER BY id`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		live := ""
		for rows.Next() {
			var id, expires, revoked string
			if err := rows.Scan(&id, &expires, &revoked); err != nil {
				t.Fatal(err)
			}
			if revoked != "" {
				t.Errorf("%s: %s was revoked", when, id)
			}
			if expires > now.Format(time.RFC3339) {
				live += id + " "
			}
		}
		if live != want {
			t.Errorf("%s: live %q, want %q", when, live, want)
		}
		var n int
		if err := s.DB().QueryRow(`SELECT count(*) FROM audit_events WHERE event='org.export_sign_ins_ended' AND object_id='org_a'`).Scan(&n); err != nil || n != audits {
			t.Errorf("%s: %d audit rows (%v), want %d", when, n, err, audits)
		}
	}
	listed := func(status string, revision int64) {
		dir.orgs = []suitedir.Org{{ID: "org_a", Status: status, Revision: revision, HomeRegion: "eu", Enabled: true, Export: suitedir.OptIn(status != "active")}}
	}
	listed("suspended", 4)
	check("still paused", "a_export a_plain b_export ", 0)
	listed("active", 5)
	check("active again", "a_plain b_export ", 1)
	session("a_later", "usr_a", 1) // KyIdentity paused the org again, and that isn't mirrored yet
	check("nothing new listed", "a_later a_plain b_export ", 1)
	listed("suspended", 6)
	check("paused again", "a_later a_plain b_export ", 1)
	listed("active", 7)
	check("active once more", "a_plain b_export ", 2)
	// A pause and its end between two polls: only the revision tells.
	session("a_between", "usr_a", 1)
	listed("active", 9)
	check("paused and resumed in between", "a_plain b_export ", 3)
}

// KyIdentity's "export" is mirrored with each listing, and gone with the next one that lacks it. A server
// upgraded from one that didn't know the field reads every org again, whatever revision that one had reached.
func TestPollMirrorsExport(t *testing.T) {
	s := open(t)
	for _, q := range []string{
		`UPDATE server_settings SET value='multi' WHERE key='tenancy_mode'`,
		`INSERT INTO server_settings(key,value,updated_at) VALUES('region','eu','t'),('cell:eu','','t'),('staff_org_id','org_staff','t'),('org_poll_revision','9','t')`,
		`INSERT INTO orgs(id,status,revision,home_region) VALUES('org_a','suspended',9,'eu'),('org_b','suspended',8,'eu')`,
	} {
		if _, err := s.DB().Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	listed := func(id, status string, revision int64, export bool) suitedir.Org {
		return suitedir.Org{ID: id, Status: status, Revision: revision, HomeRegion: "eu", Enabled: true, Export: suitedir.OptIn(export)}
	}
	dir := &fakeDirectory{orgs: []suitedir.Org{listed("org_b", "suspended", 8, false), listed("org_a", "suspended", 9, true)}}
	p := New(s.DB(), dir.list)
	open := func() (out string) {
		t.Helper()
		if err := p.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err := s.DB().QueryRow(`SELECT CASE WHEN ` + storage.OrgExports("'org_a'") + ` THEN '1' ELSE '0' END||CASE WHEN ` + storage.OrgExports("'org_b'") + ` THEN '1' ELSE '0' END`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if got := open(); got != "10" {
		t.Fatalf("after the upgrade: %q", got)
	}
	dir.orgs = []suitedir.Org{listed("org_a", "suspended", 10, false), listed("org_b", "suspended", 11, true)}
	if got := open(); got != "01" {
		t.Fatalf("after a block and a pause: %q", got)
	}
	// A server from before the field, polling in a rolling update, writes the block of org_b as it always did.
	if _, err := s.DB().Exec(`INSERT INTO orgs(id,status,revision,enabled,home_region,seen_at) VALUES('org_b','suspended',12,1,'eu','t') ON CONFLICT(id) DO UPDATE SET status=excluded.status,revision=excluded.revision,enabled=excluded.enabled,seen_at=excluded.seen_at WHERE excluded.revision>=orgs.revision`); err != nil {
		t.Fatal(err)
	}
	dir.orgs = nil
	if got := open(); got != "00" {
		t.Fatalf("after a block an older server took: %q", got)
	}
	dir.orgs = []suitedir.Org{listed("org_b", "suspended", 12, true)}
	if got := open(); got != "01" {
		t.Fatalf("after reading that revision here: %q", got)
	}
}

// C4, no moves: a listing that puts a serving org in a cell this deployment does not serve
// stops it here, and its sessions stay as for a suspension.
func TestPollStopsAnOrgMovedToAnotherCell(t *testing.T) {
	s := open(t)
	for _, q := range []string{
		`UPDATE server_settings SET value='multi' WHERE key='tenancy_mode'`,
		`INSERT INTO server_settings(key,value,updated_at) VALUES('region','eu','t'),('cell:eu','','t'),('staff_org_id','org_staff','t')`,
		`INSERT INTO orgs(id,status,revision,home_region) VALUES('org_a','active',1,'eu')`,
		`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,created_at,updated_at,org_id) VALUES('usr_a','a','x','x',1,'t','t','org_a')`,
		`INSERT INTO sessions(id,user_id,token_hash,csrf_hash,created_at,expires_at,hard_expires_at) VALUES('ses_a','usr_a','h','c','t','2099-01-01T00:00:00Z','2099-01-01T00:00:00Z')`,
	} {
		if _, err := s.DB().Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	dir := &fakeDirectory{orgs: []suitedir.Org{{ID: "org_a", Status: "active", Revision: 2, HomeRegion: "us-east-2", Enabled: true}}}
	if err := New(s.DB(), dir.list).Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.DB().QueryRow(`SELECT count(*) FROM sessions WHERE user_id='usr_a'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("%d sessions after the move to another cell, want the one there was (%v)", n, err)
	}
}

// C4, no moves: a listing that moves an org between two served cells keeps its home_region (its
// objects' cell), stops it with an audited refusal, and serves it again once the move is undone.
func TestPollRefusesToMoveAnOrgBetweenServedCells(t *testing.T) {
	s := open(t)
	for _, q := range []string{
		`UPDATE server_settings SET value='multi' WHERE key='tenancy_mode'`,
		`INSERT INTO server_settings(key,value,updated_at) VALUES('region','eu','t'),('cell:eu','','t'),('cell:us-east-2','','t'),('staff_org_id','org_staff','t')`,
		`INSERT INTO orgs(id,status,revision,enabled,home_region) VALUES('org_a','active',1,1,'eu')`,
		`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,created_at,updated_at,org_id) VALUES('usr_a','a','x','x',1,'t','t','org_a')`,
		`INSERT INTO sessions(id,user_id,token_hash,csrf_hash,created_at,expires_at,hard_expires_at) VALUES('ses_a','usr_a','h','c','t','2099-01-01T00:00:00Z','2099-01-01T00:00:00Z')`,
	} {
		if _, err := s.DB().Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	dir := &fakeDirectory{orgs: []suitedir.Org{{ID: "org_a", Status: "active", Revision: 2, HomeRegion: "us-east-2", Enabled: true}}}
	p := New(s.DB(), dir.list)
	if err := p.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	count := func(q string) int {
		var n int
		if err := s.DB().QueryRow(q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if got := orgState(t, s, "org_a"); got != "active/eu/off/2" {
		t.Fatalf("after the move: %s, want the org kept in eu and stopped", got)
	}
	if n := count(`SELECT count(*) FROM sessions WHERE user_id='usr_a'`); n != 1 {
		t.Fatalf("%d sessions after the move, want the one there was", n)
	}
	if n := count(`SELECT count(*) FROM audit_events WHERE event='org.cell_move_refused' AND object_id='org_a' AND outcome='denied' AND reason_code='from=eu,to=us-east-2'`); n != 1 {
		t.Fatalf("%d refusal audit rows, want 1", n)
	}
	dir.orgs = []suitedir.Org{{ID: "org_a", Status: "active", Revision: 3, HomeRegion: "eu", Enabled: true}}
	if err := p.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := orgState(t, s, "org_a"); got != "active/eu/on/3" {
		t.Fatalf("after the move was undone: %s", got)
	}
}

// A listing that marks the staff org deleted or deletion_scheduled is refused and audited
// without stopping staff sessions or blocking customer org updates in the same poll.
func TestPollRefusesStaffOrgDeletion(t *testing.T) {
	s := open(t)
	for _, q := range []string{
		`UPDATE server_settings SET value='multi' WHERE key='tenancy_mode'`,
		`INSERT INTO server_settings(key,value,updated_at) VALUES('region','eu','t'),('cell:eu','','t'),('staff_org_id','org_staff','t')`,
		`INSERT INTO orgs(id,status,revision,enabled,home_region) VALUES('org_staff','active',1,1,'eu'),('org_a','active',1,1,'eu')`,
		`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,role,account_kind,created_at,updated_at,org_id) VALUES('usr_staff','staff','x','x',1,'admin','admin','t','t','org_staff')`,
		`INSERT INTO sessions(id,user_id,token_hash,csrf_hash,created_at,expires_at,hard_expires_at) VALUES('ses_staff','usr_staff','hs','c','t','2099-01-01T00:00:00Z','2099-01-01T00:00:00Z')`,
	} {
		if _, err := s.DB().Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	dir := &fakeDirectory{orgs: []suitedir.Org{
		{ID: "org_staff", Status: "deleted", Revision: 2, HomeRegion: "eu", Enabled: false},
		{ID: "org_a", Status: "deleted", Revision: 2, HomeRegion: "eu", Enabled: false},
	}}
	p := New(s.DB(), dir.list)
	if err := p.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	count := func(q string) int {
		var n int
		if err := s.DB().QueryRow(q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if got := orgState(t, s, "org_staff"); got != "active/eu/on/1" {
		t.Fatalf("staff org after deleted listing: %s, want active/eu/on/1", got)
	}
	if got := orgState(t, s, "org_a"); got != "deleted/eu/off/2" {
		t.Fatalf("customer org after deleted listing: %s, want deleted/eu/off/2", got)
	}
	if n := count(`SELECT count(*) FROM sessions WHERE user_id='usr_staff'`); n != 1 {
		t.Fatalf("staff sessions=%d, want 1", n)
	}
	if n := count(`SELECT count(*) FROM audit_events WHERE event='org.staff_delete_refused' AND object_id='org_staff' AND outcome='denied' AND org_id IS NULL`); n != 1 {
		t.Fatalf("staff refusal audits=%d, want 1", n)
	}
	// deletion_scheduled for the staff org is refused too.
	dir.orgs = []suitedir.Org{{ID: "org_staff", Status: "deletion_scheduled", Revision: 3, HomeRegion: "eu", Enabled: true}}
	if err := p.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := orgState(t, s, "org_staff"); got != "active/eu/on/1" {
		t.Fatalf("staff org after deletion_scheduled listing: %s, want active/eu/on/1", got)
	}
	if n := count(`SELECT count(*) FROM sessions WHERE user_id='usr_staff'`); n != 1 {
		t.Fatalf("staff sessions after deletion_scheduled=%d, want 1", n)
	}
	if n := count(`SELECT count(*) FROM audit_events WHERE event='org.staff_delete_refused' AND object_id='org_staff' AND outcome='denied' AND org_id IS NULL`); n != 2 {
		t.Fatalf("staff refusal audits after deletion_scheduled=%d, want 2", n)
	}
	// A stale revision does not emit another refusal audit.
	if _, err := s.DB().Exec(`DELETE FROM server_settings WHERE key='org_feed_revision'`); err != nil {
		t.Fatal(err)
	}
	dir.orgs = []suitedir.Org{{ID: "org_staff", Status: "deleted", Revision: 0, HomeRegion: "eu", Enabled: false}}
	if err := p.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := count(`SELECT count(*) FROM audit_events WHERE event='org.staff_delete_refused' AND object_id='org_staff' AND outcome='denied' AND org_id IS NULL`); n != 2 {
		t.Fatalf("stale staff refusal audits=%d, want 2", n)
	}
}

// KyIdentity lists the staff org under a region of its own ("local"), not the cell this database binds
// it to, and with whatever it says about apps. Neither turns it off here; only its status stops it.
func TestPollStopsTheStaffOrgOnlyByItsStatus(t *testing.T) {
	s := open(t)
	for _, q := range []string{
		`UPDATE server_settings SET value='multi' WHERE key='tenancy_mode'`,
		`INSERT INTO server_settings(key,value,updated_at) VALUES('region','eu','t'),('cell:eu','','t'),('staff_org_id','org_staff','t')`,
		`INSERT INTO orgs(id,status,enabled,home_region) VALUES('org_staff','active',1,'eu'),('org_a','active',1,'eu')`,
	} {
		if _, err := s.DB().Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	dir := &fakeDirectory{}
	p := New(s.DB(), dir.list)
	for i, step := range []struct {
		status, region string
		enabled        bool
		want           string
	}{
		{"active", "local", true, "active/eu/on/1"},
		{"active", "local", false, "active/eu/on/2"},
		{"active", "eu", false, "active/eu/on/3"},
		{"suspended", "local", true, "suspended/eu/on/4"},
		{"active", "local", false, "active/eu/on/5"},
	} {
		dir.orgs = []suitedir.Org{
			{ID: "org_staff", Status: step.status, Revision: int64(i + 1), HomeRegion: step.region, Enabled: step.enabled},
			{ID: "org_a", Status: "active", Revision: int64(i + 1), HomeRegion: "local", Enabled: true},
		}
		if err := p.Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := orgState(t, s, "org_staff"); got != step.want {
			t.Fatalf("step %d: staff org %s, want %s", i, got, step.want)
		}
	}
	if got := orgState(t, s, "org_a"); got != "active/eu/off/5" {
		t.Fatalf("a customer org listed in another cell: %s", got)
	}
	audits := func(event, org string) (n int) {
		if err := s.DB().QueryRow(`SELECT count(*) FROM audit_events WHERE event=? AND object_id=?`, event, org).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := audits("org.cell_move_refused", "org_staff"); n != 0 {
		t.Fatalf("%d refused moves of the staff org", n)
	}
	if n := audits("org.stopped", "org_staff"); n != 1 {
		t.Fatalf("the staff org stopped %d times, want once by its status", n)
	}
}

func TestPollNoopSkipsGlobalWriterLock(t *testing.T) {
	s := open(t)
	p := New(s.DB(), func(_ context.Context, since int64) ([]suitedir.Org, int64, error) {
		return nil, since, nil
	})
	if err := p.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	var rows int
	if err := s.DB().QueryRow(`SELECT count(*) FROM server_settings WHERE key=?`, cursorKey).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("no-op poll wrote cursor row: count=%d err=%v", rows, err)
	}
	if !storage.OnPostgresTest() {
		return
	}
	var schema string
	if err := s.DB().QueryRow(`SELECT current_schema()`).Scan(&schema); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(os.Getenv("KYNOTES_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	other, err := storage.OpenPostgres(u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()

	// Hold the global exclusive writer lock on s while other runs a no-op poll and cursor-only advance.
	tx, err := s.DB().BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	noop := New(other.DB(), func(_ context.Context, since int64) ([]suitedir.Org, int64, error) {
		return nil, since, nil
	})
	if err := noop.Poll(ctx); err != nil {
		t.Fatalf("no-op poll blocked on global writer lock: %v", err)
	}
	cursorOnly := New(other.DB(), func(_ context.Context, since int64) ([]suitedir.Org, int64, error) {
		return nil, since + 5, nil
	})
	if err := cursorOnly.Poll(ctx); err != nil {
		t.Fatalf("cursor-only poll blocked on global writer lock: %v", err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}

	// Changing org_b must not wait on an unrelated OrgWrite lock held by org_a.
	orgTx, err := s.DB().BeginTx(storage.OrgWrite(context.Background(), "org_a"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer orgTx.Rollback()
	changeB := New(other.DB(), func(_ context.Context, since int64) ([]suitedir.Org, int64, error) {
		return []suitedir.Org{{ID: "org_b", Status: "active", Revision: since + 1, HomeRegion: "eu", Enabled: true}}, since + 1, nil
	})
	if err := changeB.Poll(ctx); err != nil {
		t.Fatalf("org_b poll blocked on org_a lock: %v", err)
	}
	if got := orgState(t, s, "org_b"); got != "active/eu/on/6" {
		t.Fatalf("org_b state=%s, want active/eu/on/6", got)
	}
}
