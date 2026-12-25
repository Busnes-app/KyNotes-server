package storage

import (
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The feed stamp is seeded when a store opens without one (a new database, or one from before the
// stamp), so an upgrade does not refuse every org before its first poll, but too old to delete
// anything for good; an existing stamp, however old, is never refreshed by opening.
func TestOpenSeedsTheFeedStampButNeverRefreshesIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.sqlite")
	reopen := func() *Store {
		t.Helper()
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	stamp := func(s *Store) (at, now int64) {
		t.Helper()
		if err := s.DB().QueryRow(`SELECT (SELECT CAST(value AS BIGINT) FROM server_settings WHERE key=?),unixepoch()`, OrgFeedReadKey).Scan(&at, &now); err != nil {
			t.Fatal(err)
		}
		return
	}
	// A new store has a stamp (in tests, from the migrated template it was copied from).
	s := reopen()
	if at, now := stamp(s); at <= 0 || at > now {
		t.Fatalf("a new store's stamp %d, database time %d", at, now)
	}
	if _, err := s.DB().Exec(`DELETE FROM server_settings WHERE key=?`, OrgFeedReadKey); err != nil {
		t.Fatal(err)
	}
	s.Close()
	// The seed is taken during Open, just past OrgDeleteFeedMaxAge: no earlier than that long before
	// it (SQLite's clock is this machine's), no later than that long before the first read after it.
	const past = int64(OrgDeleteFeedMaxAge/time.Second) + 1
	before := time.Now().Unix() - 1
	s = reopen()
	if at, now := stamp(s); at < before-past || at > now-past {
		t.Fatalf("an upgraded store's stamp %d, database time %d", at, now)
	}
	if _, err := s.DB().Exec(`UPDATE server_settings SET value='1000' WHERE key=?`, OrgFeedReadKey); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = reopen()
	defer s.Close()
	if at, _ := stamp(s); at != 1000 {
		t.Fatalf("opening refreshed an old stamp to %d", at)
	}
}

// Past OrgFeedMaxAge, or during a restore's replay, an org whose last answer would serve is
// pending, never stopped; a stopping answer stays stopped however old; the staff org never ages.
// During the replay so is an org the replay has not read yet (stale, unless it was disabled or is in
// another cell); outside one, a stale org is missing from KyIdentity's listing and is refused.
func TestAnOldFeedMakesServingOrgsPendingNotStopped(t *testing.T) {
	s := openFresh(t)
	db := s.DB()
	for _, q := range []string{
		`UPDATE server_settings SET value='multi' WHERE key='tenancy_mode'`,
		`INSERT INTO server_settings(key,value,updated_at) VALUES('staff_org_id','org_staff','t'),('region','eu','t'),('cell:eu','','t')`,
		`INSERT INTO orgs(id,status,enabled,home_region) VALUES('org_staff','active',1,'eu'),('org_a','active',1,'eu'),('org_paused','suspended',1,'eu'),
			('org_off','active',0,'eu'),('org_far','active',1,'us'),('org_gone','deleted',1,'eu'),('org_closing','deletion_scheduled',1,'eu'),
			('org_stale','stale',1,'eu'),('org_stale_off','stale',0,'eu'),('org_stale_far','stale',1,'us')`,
		`INSERT INTO orgs(id,status,enabled,home_region,revision,export_revision) VALUES('org_unpaid','suspended',1,'eu',3,3),('org_unpaid_off','suspended',0,'eu',3,3),('org_unpaid_far','suspended',1,'us',3,3),('org_unpaid_moved_on','suspended',1,'eu',4,3),('org_closed','deletion_scheduled',0,'eu',3,0),('org_erased','deleted',1,'eu',3,3)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	orgs := []string{"org_staff", "org_a", "org_paused", "org_off", "org_far", "org_gone", "org_closing", "org_missing", "org_stale", "org_stale_off", "org_stale_far", "org_unpaid", "org_unpaid_off", "org_unpaid_far", "org_unpaid_moved_on", "org_closed", "org_erased"}
	states := func() string {
		t.Helper()
		var out []string
		for _, id := range orgs {
			var serves, exports, pending, exportPending int
			if err := db.QueryRow(`SELECT CASE WHEN `+OrgServes("?")+` THEN 1 ELSE 0 END,CASE WHEN `+OrgExports("?")+` THEN 1 ELSE 0 END,CASE WHEN `+OrgPending("?")+` THEN 1 ELSE 0 END,CASE WHEN `+OrgExportPending("?")+` THEN 1 ELSE 0 END`,
				id, id, id, id).Scan(&serves, &exports, &pending, &exportPending); err != nil {
				t.Fatal(err)
			}
			out = append(out, id+"="+strconv.Itoa(serves)+strconv.Itoa(exports)+strconv.Itoa(pending)+strconv.Itoa(exportPending))
		}
		return strings.Join(out, " ")
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	// Each org: serves, exports, pending, export pending.
	const current = "org_staff=1000 org_a=1000 org_paused=0000 org_off=0000 org_far=0000 org_gone=0000 org_closing=0100 org_missing=0000 org_stale=0000 org_stale_off=0000 org_stale_far=0000 org_unpaid=0100 org_unpaid_off=0000 org_unpaid_far=0000 org_unpaid_moved_on=0000 org_closed=0000 org_erased=0000"
	if got := states(); got != current {
		t.Fatalf("a current feed:\n got %s\nwant %s", got, current)
	}
	exec(`UPDATE server_settings SET value=CAST(unixepoch()-? AS TEXT) WHERE key=?`, int64(OrgFeedMaxAge.Seconds())+1, OrgFeedReadKey)
	if got, want := states(), "org_staff=1000 org_a=0010 org_paused=0000 org_off=0000 org_far=0000 org_gone=0000 org_closing=0001 org_missing=0000 org_stale=0000 org_stale_off=0000 org_stale_far=0000 org_unpaid=0001 org_unpaid_off=0000 org_unpaid_far=0000 org_unpaid_moved_on=0000 org_closed=0000 org_erased=0000"; got != want {
		t.Fatalf("an old feed:\n got %s\nwant %s", got, want)
	}
	exec(`UPDATE server_settings SET value=CAST(unixepoch()-? AS TEXT) WHERE key=?`, int64(OrgFeedMaxAge.Seconds())-60, OrgFeedReadKey)
	if got := states(); got != current {
		t.Fatalf("a feed just inside the limit:\n got %s\nwant %s", got, current)
	}
	// A stamp ahead of the database's clock counts up to orgFeedMaxAhead; further, it is no proof.
	exec(`UPDATE server_settings SET value=CAST(unixepoch()+? AS TEXT) WHERE key=?`, int64(orgFeedMaxAhead.Seconds()), OrgFeedReadKey)
	if got := states(); got != current {
		t.Fatalf("a stamp 5 minutes ahead:\n got %s\nwant %s", got, current)
	}
	exec(`UPDATE server_settings SET value=CAST(unixepoch()+? AS TEXT) WHERE key=?`, int64(orgFeedMaxAhead.Seconds())+30, OrgFeedReadKey)
	if got, want := states(), "org_staff=1000 org_a=0010 org_paused=0000 org_off=0000 org_far=0000 org_gone=0000 org_closing=0001 org_missing=0000 org_stale=0000 org_stale_off=0000 org_stale_far=0000 org_unpaid=0001 org_unpaid_off=0000 org_unpaid_far=0000 org_unpaid_moved_on=0000 org_closed=0000 org_erased=0000"; got != want {
		t.Fatalf("a stamp further ahead:\n got %s\nwant %s", got, want)
	}
	exec(`UPDATE server_settings SET value=CAST(unixepoch() AS TEXT) WHERE key=?`, OrgFeedReadKey)
	exec(`INSERT INTO server_settings(key,value,updated_at) VALUES(?,'pending','t')`, RestoreReplayKey)
	if got, want := states(), "org_staff=1000 org_a=0010 org_paused=0000 org_off=0000 org_far=0000 org_gone=0000 org_closing=0001 org_missing=0000 org_stale=0010 org_stale_off=0000 org_stale_far=0000 org_unpaid=0001 org_unpaid_off=0000 org_unpaid_far=0000 org_unpaid_moved_on=0000 org_closed=0000 org_erased=0000"; got != want {
		t.Fatalf("during a restore replay:\n got %s\nwant %s", got, want)
	}
	exec(`DELETE FROM server_settings WHERE key=?`, RestoreReplayKey)
	// Deleting for good takes a read within the hour, for a customer org that would serve but for the app's switch.
	for _, c := range []struct {
		age   time.Duration
		wants string
	}{
		{0, "org_staff org_a org_off"}, {OrgDeleteFeedMaxAge - time.Minute, "org_staff org_a org_off"}, {OrgDeleteFeedMaxAge + time.Second, "org_staff"},
		{-orgFeedMaxAhead - 30*time.Second, "org_staff"},
	} {
		exec(`UPDATE server_settings SET value=CAST(unixepoch()-? AS TEXT) WHERE key=?`, int64(c.age.Seconds()), OrgFeedReadKey)
		var may []string
		for _, id := range orgs {
			var ok int
			if err := db.QueryRow(`SELECT CASE WHEN `+OrgDeletes("?")+` THEN 1 ELSE 0 END`, id).Scan(&ok); err != nil {
				t.Fatal(err)
			}
			if ok == 1 {
				may = append(may, id)
			}
		}
		if got := strings.Join(may, " "); got != c.wants {
			t.Fatalf("a read %v old: content of %q may be deleted, want %q", c.age, got, c.wants)
		}
	}
	exec(`UPDATE server_settings SET value='single' WHERE key='tenancy_mode'`)
	exec(`DELETE FROM server_settings WHERE key IN (?,?)`, RestoreReplayKey, OrgFeedReadKey)
	for _, id := range orgs {
		var pending int
		if err := db.QueryRow(`SELECT CASE WHEN `+OrgServes("?")+` AND NOT `+OrgPending("?")+` THEN 0 ELSE 1 END`, id, id).Scan(&pending); err != nil || pending != 0 {
			t.Fatalf("single mode with no stamp: %s does not simply serve (%v)", id, err)
		}
	}
}
