package orgsync

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// feedStamp is the stored last complete feed read, in unix seconds.
func feedStamp(t *testing.T, db *sql.DB) int64 {
	t.Helper()
	var at int64
	if err := db.QueryRow(`SELECT CAST(value AS BIGINT) FROM server_settings WHERE key=?`, storage.OrgFeedReadKey).Scan(&at); err != nil {
		t.Fatal(err)
	}
	return at
}

func setFeedStamp(t *testing.T, db *sql.DB, at int64) {
	t.Helper()
	if _, err := db.Exec(`UPDATE server_settings SET value=? WHERE key=?`, strconv.FormatInt(at, 10), storage.OrgFeedReadKey); err != nil {
		t.Fatal(err)
	}
}

// dbNow is the database's clock in unix seconds.
func dbNow(t *testing.T, db *sql.DB) int64 {
	t.Helper()
	var now int64
	if err := db.QueryRow(`SELECT unixepoch()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	return now
}

// multiMode makes db a multi-tenant store serving cell eu, with org_a active there.
func multiMode(t *testing.T, db *sql.DB) {
	t.Helper()
	for _, q := range []string{
		`UPDATE server_settings SET value='multi' WHERE key='tenancy_mode'`,
		`INSERT INTO server_settings(key,value,updated_at) VALUES('staff_org_id','org_staff','t'),('region','eu','t'),('cell:eu','','t')`,
		`INSERT INTO orgs(id,status,enabled,home_region) VALUES('org_staff','active',1,'eu'),('org_a','active',1,'eu')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
}

func serves(t *testing.T, db *sql.DB, org string) bool {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT CASE WHEN `+storage.OrgServes("?")+` THEN 1 ELSE 0 END`, org).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n == 1
}

// Only a feed read that reached the end of the listing moves the stamp, to the database's time:
// a failed read and one cut short at its page bound leave it, an empty listing moves it, and the
// poller's own clock, set far behind or ahead, changes nothing.
func TestTheFeedStampMovesOnlyOnACompleteRead(t *testing.T) {
	s := open(t)
	db := s.DB()
	near := func(what string) {
		t.Helper()
		if got, now := feedStamp(t, db), dbNow(t, db); got < now-5 || got > now {
			t.Fatalf("%s: stamp %d, database time %d", what, got, now)
		}
	}
	if got, now := feedStamp(t, db), dbNow(t, db); got <= 0 || got > now {
		t.Fatalf("seeded when the store opened: stamp %d, database time %d", got, now)
	}
	const old = 1000
	setFeedStamp(t, db, old)

	failing := New(db, func(context.Context, int64) ([]suitedir.Org, int64, error) { return nil, 0, errors.New("unreachable") })
	if err := failing.Poll(context.Background()); err == nil {
		t.Fatal("a failed read succeeded")
	}
	if got := feedStamp(t, db); got != old {
		t.Fatalf("a failed read moved the stamp to %d", got)
	}
	cut := New(db, func(_ context.Context, since int64) ([]suitedir.Org, int64, error) {
		if since > 0 {
			return nil, 0, errors.New("unreachable")
		}
		return []suitedir.Org{{ID: "org_a", Status: "active", Revision: since + 1, HomeRegion: "eu", Enabled: true},
			{ID: "org_b", Status: "active", Revision: since + 2, HomeRegion: "eu", Enabled: true}}, since + 1, nil
	})
	if err := cut.Poll(context.Background()); err == nil {
		t.Fatal("a read that never reached the end succeeded")
	}
	if got := feedStamp(t, db); got != old {
		t.Fatalf("a read cut short moved the stamp to %d", got)
	}

	for _, clock := range []time.Time{time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)} {
		dir := &fakeDirectory{orgs: []suitedir.Org{{ID: "org_a", Status: "active", Revision: 7, HomeRegion: "eu", Enabled: true}}}
		p := New(db, dir.list)
		p.now = func() time.Time { return clock }
		setFeedStamp(t, db, old)
		if err := p.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
		near("a complete read on a replica whose clock reads " + clock.Format("2006"))
		setFeedStamp(t, db, old)
		if err := p.Poll(context.Background()); err != nil { // nothing new: an empty, complete listing
			t.Fatal(err)
		}
		near("an empty listing on a replica whose clock reads " + clock.Format("2006"))
	}
}

// A stamp left ahead of the database's clock (the clock was wrong and stepped back) stops serving,
// and the next complete read, empty or not, lowers it to the database's time.
func TestACompleteReadLowersAStampFromTheFuture(t *testing.T) {
	db := open(t).DB()
	multiMode(t, db)
	for what, orgs := range map[string][]suitedir.Org{"an empty listing": nil,
		"a listing": {{ID: "org_a", Status: "active", Revision: 7, HomeRegion: "eu", Enabled: true}}} {
		setFeedStamp(t, db, dbNow(t, db)+int64((48*time.Hour).Seconds()))
		if serves(t, db, "org_a") || !serves(t, db, "org_staff") {
			t.Fatalf("a stamp two days ahead: org_a serves %t, staff %t", serves(t, db, "org_a"), serves(t, db, "org_staff"))
		}
		if err := New(db, (&fakeDirectory{orgs: orgs}).list).Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
		if got, now := feedStamp(t, db), dbNow(t, db); got > now || got < now-5 || !serves(t, db, "org_a") {
			t.Fatalf("%s left the stamp at %d, database time %d, org_a serves %t", what, got, now, serves(t, db, "org_a"))
		}
	}
}

// Replicas share one stamp: a read on one makes the org serve on another, and an old stamp stops
// it on both. The staff org never ages.
func TestReplicasShareTheFeedStamp(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.sqlite")
	one, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { one.Close() })
	other, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { other.Close() })
	multiMode(t, one.DB())
	setFeedStamp(t, one.DB(), dbNow(t, one.DB())-int64(storage.OrgFeedMaxAge.Seconds())-1)
	for name, db := range map[string]*sql.DB{"one": one.DB(), "other": other.DB()} {
		if serves(t, db, "org_a") || !serves(t, db, "org_staff") {
			t.Fatalf("%s with an old stamp: org_a serves %t, staff %t", name, serves(t, db, "org_a"), serves(t, db, "org_staff"))
		}
	}
	if err := New(one.DB(), (&fakeDirectory{}).list).Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !serves(t, other.DB(), "org_a") {
		t.Fatal("a read on one replica did not reach the other")
	}
}
