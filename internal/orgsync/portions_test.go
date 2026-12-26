package orgsync

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"net/url"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// manyOrgs lists n active orgs of cell eu with the revisions 1 to n.
func manyOrgs(n int) []suitedir.Org {
	orgs := make([]suitedir.Org, n)
	for i := range orgs {
		orgs[i] = suitedir.Org{ID: fmt.Sprintf("org_n%04d", i+1), Status: "active", Revision: int64(i + 1), HomeRegion: "eu", Enabled: true}
	}
	return orgs
}

func cursorAndOrgs(t *testing.T, db *sql.DB) (cursor int64, orgs int) {
	t.Helper()
	if err := db.QueryRow(`SELECT (SELECT COALESCE(MAX(CAST(value AS BIGINT)),0) FROM server_settings WHERE key=?),(SELECT COUNT(*) FROM orgs WHERE id LIKE 'org_n%')`, cursorKey).Scan(&cursor, &orgs); err != nil {
		t.Fatal(err)
	}
	return cursor, orgs
}

// cutPoll polls and cancels the attempt at the nth reading of the poller's clock after the listing arrived. A
// portion takes three: two for each statement's worth of orgs and one at its cursor.
func cutPoll(t *testing.T, p *Poller, n int) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clock, list, listed := p.now, p.list, false
	defer func() { p.now, p.list = clock, list }()
	p.list = func(ctx context.Context, since int64) ([]suitedir.Org, int64, error) {
		listed = true
		return list(ctx, since)
	}
	p.now = func() time.Time {
		if listed {
			if n--; n == 0 {
				cancel()
			}
		}
		return clock()
	}
	if err := p.Poll(ctx); err == nil {
		t.Fatal("the poll was not cut off")
	}
}

// A listing of every org is written in portions: an attempt that is cut off keeps the ones it wrote, the next
// goes on behind them, and only the end of the listing says that the feed was read.
func TestACutOffListingGoesOnWhereItStopped(t *testing.T) {
	s := open(t)
	multiMode(t, s.DB())
	setFeedStamp(t, s.DB(), 1000)
	dir := &fakeDirectory{orgs: manyOrgs(2100)}
	p := New(s.DB(), dir.list)

	cutPoll(t, p, 1)
	if cursor, orgs := cursorAndOrgs(t, s.DB()); cursor != 0 || orgs != 0 {
		t.Fatalf("cut in the first portion: cursor %d, %d orgs", cursor, orgs)
	}
	cutPoll(t, p, 4)
	if cursor, orgs := cursorAndOrgs(t, s.DB()); cursor != portionOrgs || orgs != portionOrgs {
		t.Fatalf("cut in the second portion: cursor %d, %d orgs", cursor, orgs)
	}
	if at := feedStamp(t, s.DB()); at != 1000 {
		t.Fatalf("half a listing moved the stamp to %d", at)
	}

	before := dbNow(t, s.DB())
	if err := p.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if cursor, orgs := cursorAndOrgs(t, s.DB()); cursor != 2100 || orgs != 2100 {
		t.Fatalf("after the end: cursor %d, %d orgs", cursor, orgs)
	}
	if at := feedStamp(t, s.DB()); at < before {
		t.Fatalf("the end of the listing left the stamp at %d", at)
	}
	if fmt.Sprint(dir.calls) != fmt.Sprint([]int64{0, 0, portionOrgs}) {
		t.Fatalf("asked for the orgs since %v", dir.calls)
	}
}

// The cursor can't stand inside a revision, so the orgs that share one are written together.
func TestAPortionDoesNotSplitARevision(t *testing.T) {
	s := open(t)
	multiMode(t, s.DB())
	orgs := manyOrgs(400)
	for i := portionOrgs - 2; i < portionOrgs+3; i++ {
		orgs[i].Revision = portionOrgs - 1
	}
	dir := &fakeDirectory{orgs: orgs}
	p := New(s.DB(), dir.list)
	cutPoll(t, p, 6) // the first portion is more than one statement writes
	if cursor, n := cursorAndOrgs(t, s.DB()); cursor != portionOrgs-1 || n != portionOrgs+3 {
		t.Fatalf("first portion: cursor %d, %d orgs", cursor, n)
	}
	if err := p.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if cursor, n := cursorAndOrgs(t, s.DB()); cursor != 400 || n != 400 {
		t.Fatalf("after the end: cursor %d, %d orgs", cursor, n)
	}
}

// An org behind the point where an attempt was cut off keeps what it had, and its suspension arrives with the
// next attempt.
func TestASuspensionBehindACutArrivesWithTheNextPoll(t *testing.T) {
	for name, cut := range map[string]int{"in the first portion": 2, "in the second": 4} {
		t.Run(name, func(t *testing.T) {
			s := open(t)
			multiMode(t, s.DB())
			orgs := manyOrgs(300)
			orgs[portionOrgs+50] = suitedir.Org{ID: "org_a", Status: "suspended", Revision: portionOrgs + 51, HomeRegion: "eu", Enabled: true}
			p := New(s.DB(), (&fakeDirectory{orgs: orgs}).list)
			cutPoll(t, p, cut)
			if !serves(t, s.DB(), "org_a") {
				t.Fatal("an org the poll did not reach stopped")
			}
			if err := p.Poll(context.Background()); err != nil {
				t.Fatal(err)
			}
			if serves(t, s.DB(), "org_a") || !serves(t, s.DB(), "org_n0300") {
				t.Fatal("the next poll did not finish the listing")
			}
			var stops int
			if err := s.DB().QueryRow(`SELECT COUNT(*) FROM audit_events WHERE event='org.stopped' AND object_id='org_a'`).Scan(&stops); err != nil || stops != 1 {
				t.Fatalf("org.stopped rows = %d, %v", stops, err)
			}
		})
	}
}

// An org that changes while its listing is read is in it twice; both states count, in their order.
func TestAnOrgListedTwice(t *testing.T) {
	s := open(t)
	multiMode(t, s.DB())
	orgs := manyOrgs(3)
	orgs[0].ID, orgs[1].ID, orgs[2].ID = "org_a", "org_b", "org_a"
	orgs[0].Status = "suspended"
	p := New(s.DB(), (&fakeDirectory{orgs: orgs}).list)
	if err := p.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := orgState(t, s, "org_a"); got != "active/eu/on/3" {
		t.Fatalf("org_a = %s", got)
	}
	var stops int
	if err := s.DB().QueryRow(`SELECT COUNT(*) FROM audit_events WHERE event='org.stopped' AND object_id='org_a'`).Scan(&stops); err != nil || stops != 1 {
		t.Fatalf("org.stopped rows = %d, %v", stops, err)
	}
}

// A poll that is slower than another replica's doesn't take the cursor back.
func TestThePollCursorOnlyMovesForward(t *testing.T) {
	s := open(t)
	multiMode(t, s.DB())
	dir := &fakeDirectory{orgs: manyOrgs(3)}
	p := New(s.DB(), func(ctx context.Context, since int64) ([]suitedir.Org, int64, error) {
		orgs, next, err := dir.list(ctx, since)
		if _, e := s.DB().Exec(`INSERT INTO server_settings(key,value,updated_at) VALUES(?,'10','t')`, cursorKey); e != nil {
			t.Error(e)
		}
		return orgs, next, err
	})
	if err := p.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if cursor, orgs := cursorAndOrgs(t, s.DB()); cursor != 10 || orgs != 3 {
		t.Fatalf("cursor %d, %d orgs", cursor, orgs)
	}
}

// A first read of more than 2,000 orgs from a database a few milliseconds away ends within the time that a
// sign-in waits for it.
func TestALargeListingFromADistantDatabase(t *testing.T) {
	if !storage.OnPostgresTest() {
		t.Skip("needs KYNOTES_TEST_DATABASE_URL")
	}
	st := open(t)
	var schema string
	if err := st.DB().QueryRow(`SELECT current_schema()`).Scan(&schema); err != nil {
		t.Fatal(err)
	}
	dsn, err := url.Parse(os.Getenv("KYNOTES_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	var trips atomic.Int64
	dsn.Host = distant(t, dsn.Host, 3*time.Millisecond, &trips)
	q := dsn.Query()
	q.Set("search_path", schema)
	dsn.RawQuery = q.Encode()
	far, err := storage.OpenPostgres(dsn.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { far.Close() })
	multiMode(t, st.DB())

	p := New(far.DB(), (&fakeDirectory{orgs: manyOrgs(2100)}).list)
	trips.Store(0)
	start := time.Now()
	if err := p.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	took := time.Since(start)
	t.Logf("2,100 orgs in %v, %d trips", took, trips.Load())
	if cursor, orgs := cursorAndOrgs(t, st.DB()); cursor != 2100 || orgs != 2100 {
		t.Fatalf("cursor %d, %d orgs", cursor, orgs)
	}
	if took > 5*time.Second || trips.Load() > 400 {
		t.Fatalf("took %v and %d trips", took, trips.Load())
	}
}

// distant puts a relay in front of the server at addr that holds back what a client sends for delay, and
// counts it: one trip for each statement that waits for its answer.
func distant(t *testing.T, addr string, delay time.Duration, trips *atomic.Int64) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	pass := func(to, from net.Conn, each func()) {
		defer to.Close()
		defer from.Close()
		buf := make([]byte, 1<<20)
		for {
			n, err := from.Read(buf)
			if n > 0 {
				each()
				if _, err := to.Write(buf[:n]); err != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}
	go func() {
		for {
			client, err := ln.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp", addr)
			if err != nil {
				client.Close()
				continue
			}
			go pass(server, client, func() { trips.Add(1); time.Sleep(delay) })
			go pass(client, server, func() {})
		}
	}()
	return ln.Addr().String()
}

// What ends with a deletion ends in every deleted org of a listing: also where only a push subscription is left,
// and never in an org whose row the listing did not change.
func TestDeletionsInOneListing(t *testing.T) {
	s := open(t)
	multiMode(t, s.DB())
	for _, q := range []string{
		`INSERT INTO orgs(id,status,revision,enabled,home_region) VALUES('org_b','active',1,1,'eu'),('org_later','active',9,1,'eu')`,
		`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,created_at,updated_at,org_id) VALUES('usr_a','a','x','x',1,'t','t','org_a'),('usr_b','b','x','x',1,'t','t','org_b'),('usr_later','l','x','x',1,'t','t','org_later')`,
		`INSERT INTO sessions(id,user_id,token_hash,csrf_hash,created_at,expires_at,hard_expires_at) VALUES('ses_a','usr_a','ha','c','t','2099-01-01T00:00:00Z','2099-01-01T00:00:00Z'),('ses_later','usr_later','hl','c','t','2099-01-01T00:00:00Z','2099-01-01T00:00:00Z')`,
		`INSERT INTO web_push_subscriptions(id,user_id,endpoint,created_at,ends_at) VALUES('wps_b','usr_b','b','t','2099-01-01T00:00:00Z'),('wps_later','usr_later','l','t','2099-01-01T00:00:00Z')`,
	} {
		if _, err := s.DB().Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	orgs := manyOrgs(3)
	for i, id := range []string{"org_a", "org_b", "org_later"} {
		orgs[i].ID, orgs[i].Status = id, "deleted"
	}
	if err := New(s.DB(), (&fakeDirectory{orgs: orgs}).list).Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	var sessions, subscriptions string
	if err := s.DB().QueryRow(`SELECT (SELECT MIN(id)||COUNT(*) FROM sessions),(SELECT MIN(id)||COUNT(*) FROM web_push_subscriptions)`).Scan(&sessions, &subscriptions); err != nil {
		t.Fatal(err)
	}
	if sessions != "ses_later1" || subscriptions != "wps_later1" {
		t.Fatalf("left: %s, %s", sessions, subscriptions)
	}
}

// Every changed org of a listing asks for its storage answer again.
func TestEveryChangedOrgOfAListingAsksAgain(t *testing.T) {
	s := open(t)
	multiMode(t, s.DB())
	orgs := manyOrgs(3)
	p := New(s.DB(), (&fakeDirectory{orgs: orgs[:2]}).list)
	if err := p.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec(`DELETE FROM org_pool`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec(`INSERT INTO org_pool(org_id,seq) VALUES('org_n0001',1),('org_n0002',1),('org_a',1)`); err != nil {
		t.Fatal(err)
	}
	orgs[0].Revision, orgs[1].Revision = 4, 5
	if err := p.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	var asked int
	if err := s.DB().QueryRow(`SELECT COUNT(*) FROM org_pool WHERE seq=CASE WHEN org_id='org_a' THEN 1 ELSE 2 END`).Scan(&asked); err != nil || asked != 3 {
		t.Fatalf("%d rows as they should be, %v", asked, err)
	}
}
