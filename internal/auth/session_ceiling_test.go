package auth

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/storage"
)

func openCeilingFixture(t *testing.T, multi bool) (*sql.DB, func()) {
	t.Helper()
	s, err := storage.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	db := s.DB()
	if multi {
		for _, q := range []string{
			`UPDATE server_settings SET value='multi' WHERE key='tenancy_mode'`,
			`INSERT INTO server_settings(key,value,updated_at) VALUES('region','local','t'),('cell:local','','t'),('staff_org_id','org_staff','t') ON CONFLICT(key) DO UPDATE SET value=excluded.value`,
			`INSERT INTO orgs(id,status,home_region,enabled) VALUES('org_staff','active','local',1) ON CONFLICT(id) DO NOTHING`,
			`INSERT INTO orgs(id,status,home_region,enabled) VALUES('org_cust','active','local',1) ON CONFLICT(id) DO NOTHING`,
			`INSERT INTO orgs(id,status,home_region,enabled) VALUES('org_closing','deletion_scheduled','local',1) ON CONFLICT(id) DO NOTHING`,
		} {
			if _, err := db.Exec(q); err != nil {
				_ = s.Close()
				t.Fatalf("%s: %v", q, err)
			}
		}
	}
	return db, func() { _ = s.Close() }
}

func seedCeilingUser(t *testing.T, db *sql.DB, id, username, kind, org, issuer, subject string) {
	t.Helper()
	role := "user"
	if kind == KindAdmin {
		role = "admin"
	}
	if org == "" {
		org = storage.DefaultOrgID
	}
	if _, err := db.Exec(
		`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,role,account_kind,status,sso_issuer,sso_subject,created_at,updated_at,org_id) VALUES(?,?,?,'salt',100000,?,?,'active',?,?,'2026-12-11T00:00:00Z','2026-12-11T00:00:00Z',?)`,
		id, username, "hash", role, kind, issuer, subject, org,
	); err != nil {
		t.Fatal(err)
	}
}

func cookieByName(w *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func reqWithCookies(cookies []*http.Cookie) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, c := range cookies {
		r.AddCookie(c)
	}
	return r
}

// mintSSOTestSession is MintSession for a sign-in through KyIdentity, the only kind multi mode serves.
func mintSSOTestSession(db *sql.DB, w http.ResponseWriter, user string, insecure bool, now time.Time) (Session, error) {
	s, err := MintSession(db, w, user, insecure, now)
	if err == nil {
		_, err = db.Exec(`UPDATE sessions SET sso_issuer='https://id.example',sso_client_id='kynotes',sso_subject='sub_'||user_id WHERE id=?`, s.ID)
	}
	return s, err
}

func TestMultiModeWebSessionCeilingAndBoundaries(t *testing.T) {
	db, closeDB := openCeilingFixture(t, true)
	defer closeDB()
	seedCeilingUser(t, db, "usr_multi", "multi", KindEveryday, "org_cust", "https://id.test", "sub-multi")

	base := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	w := httptest.NewRecorder()
	s, err := mintSSOTestSession(db, w, "usr_multi", false, base)
	if err != nil {
		t.Fatal(err)
	}
	// Minted limits: 8 h idle / 24 h absolute.
	if got := s.ExpiresAt.Sub(base); got != 8*time.Hour {
		t.Fatalf("multi idle=%v, want 8h", got)
	}
	if got := s.HardExpiresAt.Sub(base); got != 24*time.Hour {
		t.Fatalf("multi hard=%v, want 24h", got)
	}
	// Cookies capped at 24 h.
	for _, name := range []string{sessionCookie, csrfCookie} {
		c := cookieByName(w, name)
		if c == nil || c.MaxAge != 24*60*60 {
			t.Fatalf("cookie %s=%#v, want MaxAge=%d", name, c, 24*60*60)
		}
	}
	r := reqWithCookies(w.Result().Cookies())

	// Idle boundary without sliding: CheckSession never slides.
	if _, err := CheckSession(db, r, base.Add(8*time.Hour-time.Second)); err != nil {
		t.Fatalf("CheckSession at 8h-1s refused: %v", err)
	}
	if _, err := CheckSession(db, r, base.Add(8*time.Hour)); err == nil {
		t.Fatal("CheckSession at exact 8h idle boundary accepted")
	}
	if _, err := ResolveSession(db, r, base.Add(8*time.Hour)); err == nil {
		t.Fatal("ResolveSession at exact 8h idle boundary accepted")
	}

	// Below 5 m granularity: no DB slide.
	if _, err := ResolveSession(db, r, base.Add(4*time.Minute)); err != nil {
		t.Fatalf("ResolveSession at +4m: %v", err)
	}
	var expRaw string
	if err := db.QueryRow(`SELECT expires_at FROM sessions WHERE id=?`, s.ID).Scan(&expRaw); err != nil {
		t.Fatal(err)
	}
	if expRaw != base.Add(8*time.Hour).Format(time.RFC3339) {
		t.Fatalf("slid within 5m granularity: %s", expRaw)
	}

	// Past 5 m granularity: slides by 8 h (not 24 h!).
	if slid, err := ResolveSession(db, r, base.Add(6*time.Minute)); err != nil {
		t.Fatalf("ResolveSession at +6m: %v", err)
	} else if want := base.Add(8*time.Hour + 6*time.Minute); !slid.ExpiresAt.Equal(want) {
		t.Fatalf("slid expires_at=%v, want %v", slid.ExpiresAt, want)
	}

	// Repeated activity slides up to, and never past, the 24 h absolute cap.
	for _, offset := range []time.Duration{6 * time.Hour, 12 * time.Hour, 18 * time.Hour, 22 * time.Hour} {
		slid, err := ResolveSession(db, r, base.Add(offset))
		if err != nil {
			t.Fatalf("active ResolveSession at +%v: %v", offset, err)
		}
		if slid.ExpiresAt.After(base.Add(24 * time.Hour)) {
			t.Fatalf("slid past 24h hard cap at +%v: %v", offset, slid.ExpiresAt)
		}
	}
	// Exact 24 h absolute cap boundary.
	if _, err := ResolveSession(db, r, base.Add(24*time.Hour-time.Second)); err != nil {
		t.Fatalf("ResolveSession at 24h-1s refused: %v", err)
	}
	if _, err := ResolveSession(db, r, base.Add(24*time.Hour)); err == nil {
		t.Fatal("ResolveSession at exact 24h absolute boundary accepted")
	}
	// RecheckSessionTx also enforces exact 24 h boundary.
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := RecheckSessionTx(tx, s, base.Add(24*time.Hour)); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("RecheckSessionTx at 24h=%v, want ErrSessionInvalid", err)
	}
}

func TestMultiModePasswordSessionCeiling(t *testing.T) {
	db, closeDB := openCeilingFixture(t, true)
	defer closeDB()
	seedCeilingUser(t, db, "usr_staff", "staffadmin", KindAdmin, "org_staff", "", "")

	base := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	w := httptest.NewRecorder()
	s, err := MintPasswordSession(db, w, "usr_staff", "hash", false, base, func(*sql.Tx) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if got := s.ExpiresAt.Sub(base); got != 8*time.Hour {
		t.Fatalf("multi password idle=%v, want 8h", got)
	}
	if got := s.HardExpiresAt.Sub(base); got != 24*time.Hour {
		t.Fatalf("multi password hard=%v, want 24h", got)
	}
	if c := cookieByName(w, sessionCookie); c == nil || c.MaxAge != 24*60*60 {
		t.Fatalf("multi password cookie=%#v, want MaxAge=%d", c, 24*60*60)
	}
}

func TestMultiModeExportOnlySessionCap(t *testing.T) {
	db, closeDB := openCeilingFixture(t, true)
	defer closeDB()
	seedCeilingUser(t, db, "usr_exp", "exporter", KindEveryday, "org_closing", "https://id.test", "sub-exp")

	now := time.Now().UTC().Truncate(time.Second)
	w := httptest.NewRecorder()
	identity := SSOIdentity{
		Issuer:             "https://id.test",
		ClientID:           "kynotes",
		Subject:            "sub-exp",
		SessionID:          "sid-exp",
		IssuedAt:           now,
		LoginExpires:       now.Add(5 * time.Minute),
		FixedConfiguration: true,
		ExportOnly:         true,
	}
	s, err := MintSSOSession(context.Background(), db, w, "usr_exp", identity, false, "req-exp")
	if err != nil {
		t.Fatal(err)
	}
	if got := s.ExpiresAt.Sub(s.CreatedAt); got != time.Hour {
		t.Fatalf("export_only idle=%v, want 1h", got)
	}
	if got := s.HardExpiresAt.Sub(s.CreatedAt); got != time.Hour {
		t.Fatalf("export_only hard=%v, want 1h", got)
	}
	for _, name := range []string{sessionCookie, csrfCookie} {
		c := cookieByName(w, name)
		if c == nil || c.MaxAge != 60*60 {
			t.Fatalf("export_only cookie %s=%#v, want MaxAge=%d", name, c, 60*60)
		}
	}
	r := reqWithCookies(w.Result().Cookies())
	created := s.CreatedAt.Truncate(time.Second)
	// Activity at +30m must NOT slide past 1h absolute.
	slid, err := ResolveSession(db, r, created.Add(30*time.Minute))
	if err != nil {
		t.Fatalf("export_only at +30m: %v", err)
	}
	if !slid.ExpiresAt.Equal(created.Add(time.Hour)) {
		t.Fatalf("export_only slid past 1h: %v (created %v)", slid.ExpiresAt, created)
	}
	if _, err := ResolveSession(db, r, created.Add(time.Hour-time.Second)); err != nil {
		t.Fatalf("export_only at 59m59s refused: %v", err)
	}
	if _, err := ResolveSession(db, r, created.Add(time.Hour)); err == nil {
		t.Fatal("export_only at exact 1h boundary accepted")
	}
}

func TestMultiModeCapsPreUpgradeSessions(t *testing.T) {
	db, closeDB := openCeilingFixture(t, true)
	defer closeDB()
	seedCeilingUser(t, db, "usr_old", "old", KindEveryday, "org_cust", "https://id.test", "sub-old")
	seedCeilingUser(t, db, "usr_old_exp", "oldexp", KindEveryday, "org_closing", "https://id.test", "sub-old-exp")

	base := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	w := httptest.NewRecorder()
	s, err := mintSSOTestSession(db, w, "usr_old", true, base)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a pre-upgrade row that carried 24 h idle / 7 d hard.
	if _, err := db.Exec(`UPDATE sessions SET created_at=?,expires_at=?,hard_expires_at=? WHERE id=?`,
		base.Format(time.RFC3339), base.Add(24*time.Hour).Format(time.RFC3339), base.Add(7*24*time.Hour).Format(time.RFC3339), s.ID); err != nil {
		t.Fatal(err)
	}
	r := reqWithCookies(w.Result().Cookies())
	// Active use at +2h tightens expires_at to +10h (2h + 8h) and hard_expires_at to +24h.
	got, err := ResolveSession(db, r, base.Add(2*time.Hour))
	if err != nil {
		t.Fatalf("pre-upgrade at +2h: %v", err)
	}
	if !got.ExpiresAt.Equal(base.Add(10*time.Hour)) || !got.HardExpiresAt.Equal(base.Add(24*time.Hour)) {
		t.Fatalf("pre-upgrade not tightened: exp=%v hard=%v", got.ExpiresAt, got.HardExpiresAt)
	}
	// Rejected at +24h even though pre-upgrade DB had +7d.
	if _, err := ResolveSession(db, r, base.Add(24*time.Hour)); err == nil {
		t.Fatal("pre-upgrade multi session survived past 24h")
	}

	// Pre-upgrade export-only row carrying 7 d hard must expire at 1 h.
	wExp := httptest.NewRecorder()
	sExp, err := mintSSOTestSession(db, wExp, "usr_old_exp", true, base)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE sessions SET export_only=1,created_at=?,expires_at=?,hard_expires_at=? WHERE id=?`,
		base.Format(time.RFC3339), base.Add(24*time.Hour).Format(time.RFC3339), base.Add(7*24*time.Hour).Format(time.RFC3339), sExp.ID); err != nil {
		t.Fatal(err)
	}
	rExp := reqWithCookies(wExp.Result().Cookies())
	if _, err := ResolveSession(db, rExp, base.Add(time.Hour)); err == nil {
		t.Fatal("pre-upgrade export_only session survived past 1h")
	}
}

func TestPreUpgradeSessionRejectedAfterEightIdleHours(t *testing.T) {
	db, closeDB := openCeilingFixture(t, true)
	defer closeDB()
	seedCeilingUser(t, db, "usr_leg_web", "legweb", KindEveryday, "org_cust", "https://id.test", "sub-leg-web")

	base := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	w := httptest.NewRecorder()
	s, err := mintSSOTestSession(db, w, "usr_leg_web", true, base)
	if err != nil {
		t.Fatal(err)
	}
	// Pre-upgrade multi-tenant session: 24 h idle / 7 d hard, unused since base.
	if _, err := db.Exec(`UPDATE sessions SET created_at=?,expires_at=?,hard_expires_at=? WHERE id=?`,
		base.Format(time.RFC3339), base.Add(24*time.Hour).Format(time.RFC3339), base.Add(7*24*time.Hour).Format(time.RFC3339), s.ID); err != nil {
		t.Fatal(err)
	}
	r := reqWithCookies(w.Result().Cookies())

	// First use at 9 idle hours (and exact 8 h boundary) must be rejected without renewing.
	if _, err := ResolveSession(db, r, base.Add(9*time.Hour)); err == nil {
		t.Fatal("pre-upgrade session accepted after 9 idle hours")
	}
	if _, err := CheckSession(db, r, base.Add(8*time.Hour)); err == nil {
		t.Fatal("pre-upgrade session accepted at exact 8h idle boundary")
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := RecheckSessionTx(tx, s, base.Add(9*time.Hour)); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("RecheckSessionTx at 9 idle hours=%v, want ErrSessionInvalid", err)
	}
	_ = tx.Rollback()

	// Previously active at +4h under the old 24 h idle rule (expires_at = +28h): rejected at +13h (9h idle), admitted at +11h (7h idle).
	if _, err := db.Exec(`UPDATE sessions SET expires_at=?,hard_expires_at=? WHERE id=?`,
		base.Add(28*time.Hour).Format(time.RFC3339), base.Add(7*24*time.Hour).Format(time.RFC3339), s.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckSession(db, r, base.Add(13*time.Hour)); err == nil {
		t.Fatal("pre-upgrade session active at +4h accepted after 9 idle hours (+13h)")
	}
	got, err := ResolveSession(db, r, base.Add(11*time.Hour))
	if err != nil {
		t.Fatalf("pre-upgrade session active at +4h refused after 7 idle hours (+11h): %v", err)
	}
	if !got.ExpiresAt.Equal(base.Add(19*time.Hour)) || !got.HardExpiresAt.Equal(base.Add(24*time.Hour)) {
		t.Fatalf("tightened limits: exp=%v hard=%v, want +19h / +24h", got.ExpiresAt, got.HardExpiresAt)
	}
}

func TestPreUpgradeNativeDeviceRejectedAfterFourteenIdleDays(t *testing.T) {
	db, closeDB := openCeilingFixture(t, true)
	defer closeDB()
	seedCeilingUser(t, db, "usr_leg_nat", "legnat", KindEveryday, "org_cust", "https://id.test", "sub-leg-nat")

	now := time.Now().UTC().Truncate(time.Second)
	identity := SSOIdentity{
		Issuer:             "https://id.test",
		ClientID:           "kynotes",
		Subject:            "sub-leg-nat",
		SessionID:          "sid-leg-nat",
		IssuedAt:           now,
		LoginExpires:       now.Add(5 * time.Minute),
		FixedConfiguration: true,
	}
	devID, secret, err := MintNativeDevice(context.Background(), db, "usr_leg_nat", identity, NativeDevice{
		PublicKey:   "pk-leg",
		Fingerprint: "fp-leg-nat",
		Platform:    "android",
		Label:       []byte{},
	}, "req-leg-nat", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Pre-upgrade native device: 30 d idle / 90 d hard, unused since now.
	if _, err := db.Exec(`UPDATE devices SET sso_issued_at=?,expires_at=?,hard_expires_at=? WHERE id=?`,
		now.Unix(), now.Add(30*24*time.Hour).Format(time.RFC3339), now.Add(90*24*time.Hour).Format(time.RFC3339), devID); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Kynotes-Device-Id", devID)
	req.Header.Set("X-Kynotes-Device-Secret", secret)

	// First use at 15 idle days (and exact 14 d boundary) must return session_expired without renewing.
	if _, code := lookupDevice(db, req, now.Add(15*24*time.Hour), true); code != CodeSessionExpired {
		t.Fatalf("pre-upgrade native at 15 idle days: %q, want %q", code, CodeSessionExpired)
	}
	if _, code := lookupDevice(db, req, now.Add(14*24*time.Hour), false); code != CodeSessionExpired {
		t.Fatalf("pre-upgrade native at exact 14d idle boundary: %q, want %q", code, CodeSessionExpired)
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := RecheckNativeDeviceTx(tx, Device{ID: devID, UserID: "usr_leg_nat", Native: true}, now.Add(15*24*time.Hour)); !errors.Is(err, ErrDeviceExpired) {
		t.Fatalf("RecheckNativeDeviceTx at 15 idle days=%v, want ErrDeviceExpired", err)
	}
	_ = tx.Rollback()

	// Previously active at +10d under the old 30 d idle rule (expires_at = +40d): rejected at +25d (15d idle), admitted at +23d (13d idle).
	if _, err := db.Exec(`UPDATE devices SET expires_at=?,hard_expires_at=? WHERE id=?`,
		now.Add(40*24*time.Hour).Format(time.RFC3339), now.Add(90*24*time.Hour).Format(time.RFC3339), devID); err != nil {
		t.Fatal(err)
	}
	if _, code := lookupDevice(db, req, now.Add(25*24*time.Hour), false); code != CodeSessionExpired {
		t.Fatalf("pre-upgrade native active at +10d at +25d: %q, want %q", code, CodeSessionExpired)
	}
	if _, code := lookupDevice(db, req, now.Add(23*24*time.Hour), true); code != "" {
		t.Fatalf("pre-upgrade native active at +10d refused at +23d: %q", code)
	}
	var expRaw, hardRaw string
	if err := db.QueryRow(`SELECT expires_at,hard_expires_at FROM devices WHERE id=?`, devID).Scan(&expRaw, &hardRaw); err != nil {
		t.Fatal(err)
	}
	if expRaw != now.Add(30*24*time.Hour).Format(time.RFC3339) || hardRaw != now.Add(30*24*time.Hour).Format(time.RFC3339) {
		t.Fatalf("pre-upgrade native not tightened to 30d hard: exp=%s hard=%s", expRaw, hardRaw)
	}
}

func TestSingleTenantSessionLifetimesUnchanged(t *testing.T) {
	db, closeDB := openCeilingFixture(t, false)
	defer closeDB()
	seedCeilingUser(t, db, "usr_single", "single", KindEveryday, storage.DefaultOrgID, "", "")

	base := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	w := httptest.NewRecorder()
	s, err := MintSession(db, w, "usr_single", false, base)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.ExpiresAt.Sub(base); got != 24*time.Hour {
		t.Fatalf("single idle=%v, want 24h", got)
	}
	if got := s.HardExpiresAt.Sub(base); got != 7*24*time.Hour {
		t.Fatalf("single hard=%v, want 7d", got)
	}
	for _, name := range []string{sessionCookie, csrfCookie} {
		c := cookieByName(w, name)
		if c == nil || c.MaxAge != 7*24*60*60 {
			t.Fatalf("single cookie %s=%#v, want MaxAge=%d", name, c, 7*24*60*60)
		}
	}
	r := reqWithCookies(w.Result().Cookies())
	// Still live past multi-mode 8 h idle (e.g. at +12 h) and slides by 24 h.
	slid, err := ResolveSession(db, r, base.Add(12*time.Hour))
	if err != nil {
		t.Fatalf("single session refused at +12h: %v", err)
	}
	if want := base.Add(36 * time.Hour); !slid.ExpiresAt.Equal(want) {
		t.Fatalf("single slide=%v, want %v", slid.ExpiresAt, want)
	}
	// Still live past multi-mode 24 h hard cap (e.g. at +30 h), expires at 7 d.
	if _, err := ResolveSession(db, r, base.Add(30*time.Hour)); err != nil {
		t.Fatalf("single session refused at +30h: %v", err)
	}
	if _, err := ResolveSession(db, r, base.Add(7*24*time.Hour)); err == nil {
		t.Fatal("single session accepted at 7d hard boundary")
	}
}

func TestSingleTenantAcceptsAndRenewsAtExactExpiryBoundary(t *testing.T) {
	db, closeDB := openCeilingFixture(t, false)
	defer closeDB()
	seedCeilingUser(t, db, "usr_eq", "eqsingle", KindEveryday, storage.DefaultOrgID, "", "")

	base := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	w := httptest.NewRecorder()
	s, err := MintSession(db, w, "usr_eq", false, base)
	if err != nil {
		t.Fatal(err)
	}
	r := reqWithCookies(w.Result().Cookies())
	exactIdle := base.Add(SingleSessionIdle)

	// Single-tenant keeps the non-strict comparison at now == expires_at.
	if _, err := CheckSession(db, r, exactIdle); err != nil {
		t.Fatalf("single CheckSession refused at exact expires_at: %v", err)
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RecheckSessionTx(tx, s, exactIdle); err != nil {
		_ = tx.Rollback()
		t.Fatalf("single RecheckSessionTx refused at exact expires_at: %v", err)
	}
	_ = tx.Rollback()

	renewed, err := ResolveSession(db, r, exactIdle)
	if err != nil {
		t.Fatalf("single ResolveSession refused at exact expires_at: %v", err)
	}
	wantRenewed := exactIdle.Add(SingleSessionIdle)
	if !renewed.ExpiresAt.Equal(wantRenewed) {
		t.Fatalf("single renewed expires_at=%v, want %v", renewed.ExpiresAt, wantRenewed)
	}
	var dbExp string
	if err := db.QueryRow(`SELECT expires_at FROM sessions WHERE id=?`, s.ID).Scan(&dbExp); err != nil {
		t.Fatal(err)
	}
	if dbExp != wantRenewed.Format(time.RFC3339) {
		t.Fatalf("single DB expires_at=%s, want %s", dbExp, wantRenewed.Format(time.RFC3339))
	}

	// Past expires_at is rejected.
	if _, err := ResolveSession(db, r, wantRenewed.Add(time.Second)); err == nil {
		t.Fatal("single ResolveSession accepted past expires_at")
	}

	// At exact hard_expires_at (when expires_at == hard_expires_at): accepted without extending past hard; +1s rejected.
	exactHard := base.Add(SingleSessionHard)
	if _, err := db.Exec(`UPDATE sessions SET expires_at=? WHERE id=?`, exactHard.Format(time.RFC3339), s.ID); err != nil {
		t.Fatal(err)
	}
	atHard, err := ResolveSession(db, r, exactHard)
	if err != nil {
		t.Fatalf("single ResolveSession refused at exact hard_expires_at: %v", err)
	}
	if !atHard.ExpiresAt.Equal(exactHard) {
		t.Fatalf("single at hard extended expires_at=%v, want %v", atHard.ExpiresAt, exactHard)
	}
	if _, err := ResolveSession(db, r, exactHard.Add(time.Second)); err == nil {
		t.Fatal("single ResolveSession accepted past hard_expires_at")
	}
}

func TestWebSessionRenewalCompareAndSwap(t *testing.T) {
	t.Cleanup(func() { beforeSessionRenew = nil })
	db, closeDB := openCeilingFixture(t, true)
	defer closeDB()
	seedCeilingUser(t, db, "usr_cas", "casuser", KindEveryday, "org_cust", "https://id.test", "sub-cas")

	base := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	earlierTime := base.Add(time.Hour)
	earlierExp := earlierTime.Add(MultiSessionIdle)
	newerTime := base.Add(3 * time.Hour)
	newerExp := newerTime.Add(MultiSessionIdle)
	hardCap := base.Add(MultiSessionHard)

	t.Run("E2-then-E1", func(t *testing.T) {
		t.Cleanup(func() { beforeSessionRenew = nil })
		w := httptest.NewRecorder()
		s, err := mintSSOTestSession(db, w, "usr_cas", true, base)
		if err != nil {
			t.Fatal(err)
		}
		r := reqWithCookies(w.Result().Cookies())
		beforeSessionRenew = func() {
			beforeSessionRenew = nil
			if _, err := ResolveSession(db, r, newerTime); err != nil {
				t.Errorf("concurrent newer renewal failed: %v", err)
			}
		}
		delayed, err := ResolveSession(db, r, earlierTime)
		if err != nil {
			t.Fatalf("E2-then-E1 ResolveSession: %v", err)
		}
		var dbExp string
		if err := db.QueryRow(`SELECT expires_at FROM sessions WHERE id=?`, s.ID).Scan(&dbExp); err != nil {
			t.Fatal(err)
		}
		if dbExp != newerExp.Format(time.RFC3339) {
			t.Fatalf("E2-then-E1 overwrote newer DB expires_at: got %s, want %s", dbExp, newerExp.Format(time.RFC3339))
		}
		if !delayed.ExpiresAt.Equal(newerExp) {
			t.Fatalf("E2-then-E1 returned stale ExpiresAt: got %v, want %v", delayed.ExpiresAt, newerExp)
		}
	})

	t.Run("E1-then-E2", func(t *testing.T) {
		t.Cleanup(func() { beforeSessionRenew = nil })
		w := httptest.NewRecorder()
		s, err := mintSSOTestSession(db, w, "usr_cas", true, base)
		if err != nil {
			t.Fatal(err)
		}
		r := reqWithCookies(w.Result().Cookies())
		beforeSessionRenew = func() {
			beforeSessionRenew = nil
			got1, err := ResolveSession(db, r, earlierTime)
			if err != nil {
				t.Errorf("concurrent earlier renewal failed: %v", err)
				return
			}
			if !got1.ExpiresAt.Equal(earlierExp) {
				t.Errorf("earlier renewal ExpiresAt=%v, want %v", got1.ExpiresAt, earlierExp)
			}
		}
		got2, err := ResolveSession(db, r, newerTime)
		if err != nil {
			t.Fatalf("E1-then-E2 ResolveSession: %v", err)
		}
		var dbExp string
		if err := db.QueryRow(`SELECT expires_at FROM sessions WHERE id=?`, s.ID).Scan(&dbExp); err != nil {
			t.Fatal(err)
		}
		if dbExp != newerExp.Format(time.RFC3339) {
			t.Fatalf("E1-then-E2 lost later renewal in DB: got %s, want %s", dbExp, newerExp.Format(time.RFC3339))
		}
		if !got2.ExpiresAt.Equal(newerExp) {
			t.Fatalf("E1-then-E2 returned ExpiresAt=%v, want %v", got2.ExpiresAt, newerExp)
		}
	})

	t.Run("E1-then-E2-hard-cap", func(t *testing.T) {
		t.Cleanup(func() { beforeSessionRenew = nil })
		w := httptest.NewRecorder()
		s, err := mintSSOTestSession(db, w, "usr_cas", true, base)
		if err != nil {
			t.Fatal(err)
		}
		r := reqWithCookies(w.Result().Cookies())
		if _, err := db.Exec(`UPDATE sessions SET expires_at=? WHERE id=?`, base.Add(19*time.Hour).Format(time.RFC3339), s.ID); err != nil {
			t.Fatal(err)
		}
		beforeSessionRenew = func() {
			beforeSessionRenew = nil
			if _, err := ResolveSession(db, r, base.Add(13*time.Hour)); err != nil {
				t.Errorf("concurrent near-hard earlier renewal failed: %v", err)
			}
		}
		got, err := ResolveSession(db, r, base.Add(18*time.Hour))
		if err != nil {
			t.Fatalf("near-hard E1-then-E2 ResolveSession: %v", err)
		}
		var dbExp string
		if err := db.QueryRow(`SELECT expires_at FROM sessions WHERE id=?`, s.ID).Scan(&dbExp); err != nil {
			t.Fatal(err)
		}
		if dbExp != hardCap.Format(time.RFC3339) {
			t.Fatalf("near-hard DB expires_at=%s, want %s", dbExp, hardCap.Format(time.RFC3339))
		}
		if !got.ExpiresAt.Equal(hardCap) {
			t.Fatalf("near-hard returned ExpiresAt=%v, want %v", got.ExpiresAt, hardCap)
		}
	})

	for _, tc := range []struct {
		name     string
		winnerAt time.Time
		loserAt  time.Time
	}{
		{"pre-upgrade-E2-then-E1", newerTime, earlierTime},
		{"pre-upgrade-E1-then-E2", earlierTime, newerTime},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Cleanup(func() { beforeSessionRenew = nil })
			w := httptest.NewRecorder()
			s, err := mintSSOTestSession(db, w, "usr_cas", true, base)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(`UPDATE sessions SET created_at=?,expires_at=?,hard_expires_at=? WHERE id=?`,
				base.Format(time.RFC3339), base.Add(24*time.Hour).Format(time.RFC3339), base.Add(7*24*time.Hour).Format(time.RFC3339), s.ID); err != nil {
				t.Fatal(err)
			}
			r := reqWithCookies(w.Result().Cookies())
			winnerAt := tc.winnerAt
			beforeSessionRenew = func() {
				beforeSessionRenew = nil
				if _, err := ResolveSession(db, r, winnerAt); err != nil {
					t.Errorf("pre-upgrade winner failed: %v", err)
				}
			}
			got, err := ResolveSession(db, r, tc.loserAt)
			if err != nil {
				t.Fatalf("pre-upgrade ResolveSession: %v", err)
			}
			var dbExp, dbHard string
			if err := db.QueryRow(`SELECT expires_at,hard_expires_at FROM sessions WHERE id=?`, s.ID).Scan(&dbExp, &dbHard); err != nil {
				t.Fatal(err)
			}
			if dbExp != newerExp.Format(time.RFC3339) || dbHard != hardCap.Format(time.RFC3339) {
				t.Fatalf("pre-upgrade DB limits: exp=%s hard=%s, want %s / %s", dbExp, dbHard, newerExp.Format(time.RFC3339), hardCap.Format(time.RFC3339))
			}
			if !got.ExpiresAt.Equal(newerExp) || !got.HardExpiresAt.Equal(hardCap) {
				t.Fatalf("pre-upgrade returned limits: exp=%v hard=%v, want %v / %v", got.ExpiresAt, got.HardExpiresAt, newerExp, hardCap)
			}
		})
	}

	t.Run("concurrent-revocation", func(t *testing.T) {
		t.Cleanup(func() { beforeSessionRenew = nil })
		w := httptest.NewRecorder()
		s, err := mintSSOTestSession(db, w, "usr_cas", true, base)
		if err != nil {
			t.Fatal(err)
		}
		r := reqWithCookies(w.Result().Cookies())
		beforeSessionRenew = func() {
			beforeSessionRenew = nil
			if err := RevokeSession(db, s); err != nil {
				t.Errorf("concurrent RevokeSession failed: %v", err)
			}
		}
		if _, err := ResolveSession(db, r, earlierTime); err == nil {
			t.Fatal("concurrently revoked session was admitted on CAS retry")
		}
		var dbExp, dbRevoked string
		if err := db.QueryRow(`SELECT expires_at,revoked_at FROM sessions WHERE id=?`, s.ID).Scan(&dbExp, &dbRevoked); err != nil {
			t.Fatal(err)
		}
		if dbRevoked == "" || dbExp != base.Add(MultiSessionIdle).Format(time.RFC3339) {
			t.Fatalf("revoked session altered: exp=%s revoked=%q, want exp=%s non-empty revoked", dbExp, dbRevoked, base.Add(MultiSessionIdle).Format(time.RFC3339))
		}
	})

	t.Run("concurrent-expiry", func(t *testing.T) {
		t.Cleanup(func() { beforeSessionRenew = nil })
		w := httptest.NewRecorder()
		s, err := mintSSOTestSession(db, w, "usr_cas", true, base)
		if err != nil {
			t.Fatal(err)
		}
		r := reqWithCookies(w.Result().Cookies())
		expiredAt := base.Add(30 * time.Minute)
		beforeSessionRenew = func() {
			beforeSessionRenew = nil
			if _, err := db.Exec(`UPDATE sessions SET expires_at=? WHERE id=?`, expiredAt.Format(time.RFC3339), s.ID); err != nil {
				t.Errorf("concurrent expire failed: %v", err)
			}
		}
		if _, err := ResolveSession(db, r, earlierTime); err == nil {
			t.Fatal("concurrently expired session was admitted on CAS retry")
		}
		var dbExp string
		if err := db.QueryRow(`SELECT expires_at FROM sessions WHERE id=?`, s.ID).Scan(&dbExp); err != nil {
			t.Fatal(err)
		}
		if dbExp != expiredAt.Format(time.RFC3339) {
			t.Fatalf("concurrently expired session resurrected: exp=%s, want %s", dbExp, expiredAt.Format(time.RFC3339))
		}
	})

	t.Run("bounded-retries", func(t *testing.T) {
		t.Cleanup(func() { beforeSessionRenew = nil })
		// Succeeds after 2 consecutive earlier advances.
		w := httptest.NewRecorder()
		s, err := mintSSOTestSession(db, w, "usr_cas", true, base)
		if err != nil {
			t.Fatal(err)
		}
		r := reqWithCookies(w.Result().Cookies())
		conflicts := 0
		beforeSessionRenew = func() {
			conflicts++
			if conflicts <= 2 {
				step := base.Add(MultiSessionIdle).Add(time.Duration(conflicts) * 20 * time.Minute)
				if _, err := db.Exec(`UPDATE sessions SET expires_at=? WHERE id=?`, step.Format(time.RFC3339), s.ID); err != nil {
					t.Errorf("conflict %d update failed: %v", conflicts, err)
				}
			}
		}
		got, err := ResolveSession(db, r, newerTime)
		beforeSessionRenew = nil
		if err != nil {
			t.Fatalf("multi-conflict ResolveSession: %v", err)
		}
		if conflicts != 3 {
			t.Fatalf("expected 3 CAS attempts (2 conflicts + 1 success), got %d", conflicts)
		}
		if !got.ExpiresAt.Equal(newerExp) {
			t.Fatalf("multi-conflict returned ExpiresAt=%v, want %v", got.ExpiresAt, newerExp)
		}
		var dbExp string
		if err := db.QueryRow(`SELECT expires_at FROM sessions WHERE id=?`, s.ID).Scan(&dbExp); err != nil {
			t.Fatal(err)
		}
		if dbExp != newerExp.Format(time.RFC3339) {
			t.Fatalf("multi-conflict DB expires_at=%s, want %s", dbExp, newerExp.Format(time.RFC3339))
		}

		// Continuous conflicts stop after bounded retries (1 initial + 3 retries) and return the final stored ExpiresAt.
		wExh := httptest.NewRecorder()
		sExh, err := mintSSOTestSession(db, wExh, "usr_cas", true, base)
		if err != nil {
			t.Fatal(err)
		}
		rExh := reqWithCookies(wExh.Result().Cookies())
		attempts := 0
		var lastStored time.Time
		beforeSessionRenew = func() {
			attempts++
			lastStored = base.Add(MultiSessionIdle).Add(time.Duration(attempts) * 10 * time.Minute)
			if _, err := db.Exec(`UPDATE sessions SET expires_at=? WHERE id=?`, lastStored.Format(time.RFC3339), sExh.ID); err != nil {
				t.Errorf("exhaustion conflict %d failed: %v", attempts, err)
			}
		}
		gotExh, err := ResolveSession(db, rExh, newerTime)
		beforeSessionRenew = nil
		if err != nil {
			t.Fatalf("exhaustion ResolveSession: %v", err)
		}
		if attempts != sessionRenewMaxRetries+1 {
			t.Fatalf("CAS attempts=%d, want %d (1 initial + %d retries)", attempts, sessionRenewMaxRetries+1, sessionRenewMaxRetries)
		}
		if !gotExh.ExpiresAt.Equal(lastStored) {
			t.Fatalf("exhaustion returned ExpiresAt=%v, want stored %v", gotExh.ExpiresAt, lastStored)
		}
	})

	t.Run("single-tenant-E1-then-E2-and-E2-then-E1", func(t *testing.T) {
		t.Cleanup(func() { beforeSessionRenew = nil })
		sdb, closeSingle := openCeilingFixture(t, false)
		defer closeSingle()
		seedCeilingUser(t, sdb, "usr_cas_s", "cassingle", KindEveryday, storage.DefaultOrgID, "", "")

		e1At := base.Add(time.Hour)
		e2At := base.Add(3 * time.Hour)
		e2Exp := e2At.Add(SingleSessionIdle)

		// E1-then-E2
		w1 := httptest.NewRecorder()
		s1, err := MintSession(sdb, w1, "usr_cas_s", true, base)
		if err != nil {
			t.Fatal(err)
		}
		r1 := reqWithCookies(w1.Result().Cookies())
		beforeSessionRenew = func() {
			beforeSessionRenew = nil
			if _, err := ResolveSession(sdb, r1, e1At); err != nil {
				t.Errorf("single E1 failed: %v", err)
			}
		}
		got1, err := ResolveSession(sdb, r1, e2At)
		if err != nil {
			t.Fatalf("single E1-then-E2: %v", err)
		}
		var dbExp string
		if err := sdb.QueryRow(`SELECT expires_at FROM sessions WHERE id=?`, s1.ID).Scan(&dbExp); err != nil {
			t.Fatal(err)
		}
		if dbExp != e2Exp.Format(time.RFC3339) || !got1.ExpiresAt.Equal(e2Exp) {
			t.Fatalf("single E1-then-E2: db=%s got=%v want=%v", dbExp, got1.ExpiresAt, e2Exp)
		}

		// E2-then-E1
		w2 := httptest.NewRecorder()
		s2, err := MintSession(sdb, w2, "usr_cas_s", true, base)
		if err != nil {
			t.Fatal(err)
		}
		r2 := reqWithCookies(w2.Result().Cookies())
		beforeSessionRenew = func() {
			beforeSessionRenew = nil
			if _, err := ResolveSession(sdb, r2, e2At); err != nil {
				t.Errorf("single E2 failed: %v", err)
			}
		}
		got2, err := ResolveSession(sdb, r2, e1At)
		if err != nil {
			t.Fatalf("single E2-then-E1: %v", err)
		}
		if err := sdb.QueryRow(`SELECT expires_at FROM sessions WHERE id=?`, s2.ID).Scan(&dbExp); err != nil {
			t.Fatal(err)
		}
		if dbExp != e2Exp.Format(time.RFC3339) || !got2.ExpiresAt.Equal(e2Exp) {
			t.Fatalf("single E2-then-E1: db=%s got=%v want=%v", dbExp, got2.ExpiresAt, e2Exp)
		}
	})
}

func TestRefreshSessionCookiesCapsToRemainingHardLifetime(t *testing.T) {
	db, closeDB := openCeilingFixture(t, true)
	defer closeDB()
	seedCeilingUser(t, db, "usr_cook", "cook", KindEveryday, "org_cust", "https://id.test", "sub-cook")

	base := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	wMint := httptest.NewRecorder()
	s, err := MintSession(db, wMint, "usr_cook", false, base)
	if err != nil {
		t.Fatal(err)
	}
	origSess := cookieByName(wMint, sessionCookie)
	req := reqWithCookies(wMint.Result().Cookies())

	// Single-tenant: rewrites only csrf_token at 7 d, never kynotes_session.
	wSingle := httptest.NewRecorder()
	RefreshSessionCookies(wSingle, req, s, false, false, base.Add(10*time.Hour))
	if c := cookieByName(wSingle, sessionCookie); c != nil {
		t.Fatalf("single-tenant rewrote kynotes_session: %#v", c)
	}
	if c := cookieByName(wSingle, csrfCookie); c == nil || c.MaxAge != 7*24*60*60 {
		t.Fatalf("single-tenant csrf_token=%#v, want MaxAge=%d", c, 7*24*60*60)
	}

	// Multi-tenant mid-life: rewrites both cookies to remaining hard lifetime (14 h).
	wMulti := httptest.NewRecorder()
	RefreshSessionCookies(wMulti, req, s, false, true, base.Add(10*time.Hour))
	wantRem := int((14 * time.Hour) / time.Second)
	for _, name := range []string{sessionCookie, csrfCookie} {
		c := cookieByName(wMulti, name)
		if c == nil || c.MaxAge != wantRem || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.Path != "/" {
			t.Fatalf("multi %s=%#v, want MaxAge=%d", name, c, wantRem)
		}
	}
	if c := cookieByName(wMulti, sessionCookie); c.Value != origSess.Value || !c.HttpOnly {
		t.Fatalf("multi kynotes_session value/HttpOnly mismatch: %#v", c)
	}

	// Sub-second remaining clamps to 1 (never 0, which would omit Max-Age); expired clamps to -1.
	wSub := httptest.NewRecorder()
	RefreshSessionCookies(wSub, req, s, true, true, s.HardExpiresAt.Add(-200*time.Millisecond))
	if c := cookieByName(wSub, sessionCookie); c == nil || c.MaxAge != 1 {
		t.Fatalf("sub-second remaining kynotes_session=%#v, want MaxAge=1", c)
	}
	wExp := httptest.NewRecorder()
	RefreshSessionCookies(wExp, req, s, true, true, s.HardExpiresAt)
	if c := cookieByName(wExp, sessionCookie); c == nil || c.MaxAge != -1 {
		t.Fatalf("at-hard remaining kynotes_session=%#v, want MaxAge=-1", c)
	}

	// Export-only caps at 1 h even if HardExpiresAt is further out.
	sExp := s
	sExp.ExportOnly = true
	wExport := httptest.NewRecorder()
	RefreshSessionCookies(wExport, req, sExp, true, true, base)
	if c := cookieByName(wExport, sessionCookie); c == nil || c.MaxAge != 60*60 {
		t.Fatalf("export_only kynotes_session=%#v, want MaxAge=%d", c, 60*60)
	}
}

func TestMultiModeNativeDeviceCeilingAndBoundaries(t *testing.T) {
	if NativeDeviceIdle != 14*24*time.Hour || NativeDeviceHard != 30*24*time.Hour {
		t.Fatalf("NativeDeviceIdle=%v NativeDeviceHard=%v, want 14d / 30d", NativeDeviceIdle, NativeDeviceHard)
	}
	db, closeDB := openCeilingFixture(t, true)
	defer closeDB()
	seedCeilingUser(t, db, "usr_nat", "nat", KindEveryday, "org_cust", "https://id.test", "sub-nat")

	now := time.Now().UTC().Truncate(time.Second)
	identity := SSOIdentity{
		Issuer:             "https://id.test",
		ClientID:           "kynotes",
		Subject:            "sub-nat",
		SessionID:          "sid-nat",
		IssuedAt:           now,
		LoginExpires:       now.Add(5 * time.Minute),
		FixedConfiguration: true,
	}
	devID, secret, err := MintNativeDevice(context.Background(), db, "usr_nat", identity, NativeDevice{
		PublicKey:   "pk",
		Fingerprint: "fp-nat",
		Platform:    "android",
		Label:       []byte{},
	}, "req-nat", nil)
	if err != nil {
		t.Fatal(err)
	}
	var expRaw, hardRaw string
	if err := db.QueryRow(`SELECT expires_at,hard_expires_at FROM devices WHERE id=?`, devID).Scan(&expRaw, &hardRaw); err != nil {
		t.Fatal(err)
	}
	expAt, _ := time.Parse(time.RFC3339, expRaw)
	hardAt, _ := time.Parse(time.RFC3339, hardRaw)
	if d := expAt.Sub(now); d < 14*24*time.Hour-2*time.Second || d > 14*24*time.Hour+2*time.Second {
		t.Fatalf("native idle=%v, want 14d", d)
	}
	if d := hardAt.Sub(now); d < 30*24*time.Hour-2*time.Second || d > 30*24*time.Hour+2*time.Second {
		t.Fatalf("native hard=%v, want 30d", d)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Kynotes-Device-Id", devID)
	req.Header.Set("X-Kynotes-Device-Secret", secret)

	// Idle boundary: 14 d - 1 s ok, 14 d refused (session_expired).
	if _, code := lookupDevice(db, req, expAt.Add(-time.Second), false); code != "" {
		t.Fatalf("native at idle-1s: %q", code)
	}
	if _, code := lookupDevice(db, req, expAt, false); code != CodeSessionExpired {
		t.Fatalf("native at idle: %q, want %q", code, CodeSessionExpired)
	}

	// Sliding idle: activity at +10d pushes expires_at to +24d (not +30d).
	if _, code := lookupDevice(db, req, now.Add(10*24*time.Hour), true); code != "" {
		t.Fatalf("native slide at +10d: %q", code)
	}
	if err := db.QueryRow(`SELECT expires_at FROM devices WHERE id=?`, devID).Scan(&expRaw); err != nil {
		t.Fatal(err)
	}
	slid1, _ := time.Parse(time.RFC3339, expRaw)
	if !slid1.Equal(now.Add(24 * 24 * time.Hour)) {
		t.Fatalf("native slid to %v, want %v", slid1, now.Add(24*24*time.Hour))
	}
	// Activity at +20d caps expires_at at hardAt (30d).
	if _, code := lookupDevice(db, req, now.Add(20*24*time.Hour), true); code != "" {
		t.Fatalf("native slide at +20d: %q", code)
	}
	if err := db.QueryRow(`SELECT expires_at FROM devices WHERE id=?`, devID).Scan(&expRaw); err != nil {
		t.Fatal(err)
	}
	if expRaw != hardAt.Format(time.RFC3339) {
		t.Fatalf("native capped expires_at=%s, want hard=%s", expRaw, hardAt.Format(time.RFC3339))
	}
	// Hard boundary: 30 d - 1 s ok, 30 d refused.
	if _, code := lookupDevice(db, req, hardAt.Add(-time.Second), false); code != "" {
		t.Fatalf("native at hard-1s: %q", code)
	}
	if _, code := lookupDevice(db, req, hardAt, false); code != CodeSessionExpired {
		t.Fatalf("native at hard: %q, want %q", code, CodeSessionExpired)
	}

	// Pre-upgrade native device carrying 30 d idle / 90 d hard is capped at 30 d hard and tightened to 14 d idle.
	if _, err := db.Exec(`UPDATE devices SET sso_issued_at=?,expires_at=?,hard_expires_at=? WHERE id=?`,
		now.Unix(), now.Add(30*24*time.Hour).Format(time.RFC3339), now.Add(90*24*time.Hour).Format(time.RFC3339), devID); err != nil {
		t.Fatal(err)
	}
	if _, code := lookupDevice(db, req, now.Add(30*24*time.Hour), false); code != CodeSessionExpired {
		t.Fatalf("pre-upgrade native at 30d: %q, want %q", code, CodeSessionExpired)
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := RecheckNativeDeviceTx(tx, Device{ID: devID, UserID: "usr_nat", Native: true}, now.Add(30*24*time.Hour)); !errors.Is(err, ErrDeviceExpired) {
		t.Fatalf("RecheckNativeDeviceTx pre-upgrade at 30d=%v, want ErrDeviceExpired", err)
	}
	_ = tx.Rollback()
	if _, code := lookupDevice(db, req, now.Add(time.Hour), true); code != "" {
		t.Fatalf("pre-upgrade native active at +1h: %q", code)
	}
	if err := db.QueryRow(`SELECT expires_at,hard_expires_at FROM devices WHERE id=?`, devID).Scan(&expRaw, &hardRaw); err != nil {
		t.Fatal(err)
	}
	if expRaw != now.Add(time.Hour+14*24*time.Hour).Format(time.RFC3339) || hardRaw != now.Add(30*24*time.Hour).Format(time.RFC3339) {
		t.Fatalf("pre-upgrade native not tightened: exp=%s hard=%s", expRaw, hardRaw)
	}
}

func TestMultiModeUnboundQRDeviceCannotBypassExpiry(t *testing.T) {
	db, closeDB := openCeilingFixture(t, true)
	defer closeDB()
	seedCeilingUser(t, db, "usr_qr", "qruser", KindEveryday, "org_cust", "https://id.test", "sub-qr")

	secret := "unbound-qr-device-secret"
	sum := sha256.Sum256([]byte(secret))
	hash := "sha256:" + hex.EncodeToString(sum[:])
	now := time.Now().UTC().Truncate(time.Second)

	// Unbound non-SSO QR device (sso_issuer='' AND sso_session_id=''): refused in multi mode.
	if _, err := db.Exec(`INSERT INTO devices(id,user_id,public_key,fingerprint,secret_hash,platform,created_at) VALUES('dev_unbound','usr_qr','pk','fp-u',?,'android',?)`, hash, now.Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	reqUnbound := httptest.NewRequest(http.MethodGet, "/", nil)
	reqUnbound.Header.Set("X-Kynotes-Device-Id", "dev_unbound")
	reqUnbound.Header.Set("X-Kynotes-Device-Secret", secret)
	if _, ok := CheckDevice(db, reqUnbound, now); ok {
		t.Fatal("unbound non-SSO QR device admitted in multi mode")
	}
	if _, code := lookupDevice(db, reqUnbound, now, true); code != codeUnauthenticated {
		t.Fatalf("unbound non-SSO QR device code=%q, want %q", code, codeUnauthenticated)
	}

	// QR device bound to an SSO session follows that session's 8 h / 24 h ceiling (even for a pre-upgrade 7 d parent).
	w := httptest.NewRecorder()
	s, err := MintSession(db, w, "usr_qr", true, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE sessions SET sso_issuer='https://id.test',created_at=?,expires_at=?,hard_expires_at=? WHERE id=?`,
		now.Format(time.RFC3339), now.Add(24*time.Hour).Format(time.RFC3339), now.Add(7*24*time.Hour).Format(time.RFC3339), s.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO devices(id,user_id,public_key,fingerprint,secret_hash,platform,created_at,sso_session_id) VALUES('dev_bound','usr_qr','pk','fp-b',?,'android',?,?)`, hash, now.Format(time.RFC3339), s.ID); err != nil {
		t.Fatal(err)
	}
	reqBound := httptest.NewRequest(http.MethodGet, "/", nil)
	reqBound.Header.Set("X-Kynotes-Device-Id", "dev_bound")
	reqBound.Header.Set("X-Kynotes-Device-Secret", secret)
	// Untouched pre-upgrade parent (expires +24h, hard +7d) expires at +8h idle.
	if _, ok := CheckDevice(db, reqBound, now.Add(7*time.Hour)); !ok {
		t.Fatal("session-bound QR device refused within legacy 8h idle")
	}
	if _, ok := CheckDevice(db, reqBound, now.Add(9*time.Hour)); ok {
		t.Fatal("session-bound QR device survived past legacy 8h idle")
	}
	// Active pre-upgrade parent (last active at +16h -> expires +40h, hard +7d) caps at +24h hard.
	if _, err := db.Exec(`UPDATE sessions SET expires_at=? WHERE id=?`, now.Add(40*time.Hour).Format(time.RFC3339), s.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := CheckDevice(db, reqBound, now.Add(23*time.Hour)); !ok {
		t.Fatal("session-bound QR device refused within 24h")
	}
	if _, ok := CheckDevice(db, reqBound, now.Add(24*time.Hour)); ok {
		t.Fatal("session-bound QR device survived past multi-mode 24h hard ceiling")
	}
}
