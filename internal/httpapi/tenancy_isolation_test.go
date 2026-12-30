package httpapi

import (
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"github.com/Busnes-app/kynotes-server/internal/storage"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"
)

// addUserInOrg creates an everyday account in org (created if missing) and signs it in.
func (p *pairClient) addUserInOrg(t *testing.T, username, org string) member {
	t.Helper()
	if _, err := p.db.Exec(`INSERT INTO orgs(id,status,home_region) VALUES(?,'active','local') ON CONFLICT(id) DO NOTHING`, org); err != nil {
		t.Fatal(err)
	}
	id := mint(t, "usr")
	hash := testAuthSecretHash(t, strings.Repeat("a", 64))
	if _, err := p.db.Exec(`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,created_at,updated_at,org_id) VALUES(?,?,?,?,?,'now','now',?)`, id, username, hash, base64.StdEncoding.EncodeToString([]byte("0123456789abcdef")), 100000, org); err != nil {
		t.Fatal(err)
	}
	jar, _ := cookiejar.New(nil)
	q := &pairClient{hc: &http.Client{Jar: jar}, db: p.db, url: p.url, root: p.root}
	mintClientSession(t, q, id)
	return member{q, id}
}

// N7: an invitation to another org's account is refused identically to an unknown user ID,
// leaving no invitation row; a pre-existing cross-org invitation still reveals no identity
// and its accept answers identically to a missing invitation, leaving no membership.
func TestCrossOrgInviteeIsRefusedAsMissing(t *testing.T) {
	tm := newTeam(t)
	other := tm.owner.addUserInOrg(t, "other-org-member", "org_b")
	otherDev := other.createIdentity(t)
	invite := func(uid string) (int, string) {
		code, body := status(t, tm.owner.do(t, http.MethodPost, "/api/v1/containers/"+tm.id+"/invitations", []byte(`{"inviteeID":`+quote(uid)+`,"role":"viewer"}`), true, false))
		return code, errorCode(t, body)
	}
	gotCode, gotErr := invite(other.id)
	wantCode, wantErr := invite(mint(t, "usr"))
	if gotCode != wantCode || gotErr != wantErr || gotCode != http.StatusNotFound {
		t.Fatalf("cross-org invite=%d %s, unknown invitee=%d %s", gotCode, gotErr, wantCode, wantErr)
	}
	var invCount int
	if err := tm.owner.db.QueryRow(`SELECT count(*) FROM invitations WHERE container_id=?`, tm.id).Scan(&invCount); err != nil || invCount != 0 {
		t.Fatalf("invitations=%d %v", invCount, err)
	}
	// Defense in depth: a pre-existing cross-org pending invitation reveals no identity and cannot be accepted.
	invID := mint(t, "inv")
	token := strings.Repeat("t", 43)
	tokenSum := sha256.Sum256([]byte(token))
	if _, err := tm.owner.db.Exec(`INSERT INTO invitations(id,container_id,inviter_id,invitee_id,token_hash,role,created_at,expires_at) VALUES(?,?,?,?,?,'viewer','2026-01-01T00:00:00Z','2099-01-01T00:00:00Z')`, invID, tm.id, pairUser, other.id, hex.EncodeToString(tokenSum[:])); err != nil {
		t.Fatal(err)
	}
	if code, body := status(t, tm.owner.do(t, http.MethodGet, "/api/v1/users/"+other.id+"/identity", nil, false, false)); code != http.StatusNotFound || strings.Contains(body, otherDev) {
		t.Fatalf("cross-org identity via pre-existing invitation=%d %s", code, body)
	}
	accept := func(id, tok string) (int, string) {
		code, body := status(t, other.do(t, http.MethodPost, "/api/v1/invitations/"+id+"/accept", []byte(`{"token":`+quote(tok)+`}`), true, false))
		return code, errorCode(t, body)
	}
	gotCode, gotErr = accept(invID, token)
	wantCode, wantErr = accept(mint(t, "inv"), token)
	if gotCode != wantCode || gotErr != wantErr || gotCode != http.StatusNotFound {
		t.Fatalf("cross-org accept=%d %s, missing invitation=%d %s", gotCode, gotErr, wantCode, wantErr)
	}
	var n int
	if err := tm.owner.db.QueryRow(`SELECT count(*) FROM memberships WHERE user_id=?`, other.id).Scan(&n); err != nil || n != 0 {
		t.Fatalf("memberships=%d %v", n, err)
	}
}

// In multi mode, a steward in org A cannot invite or read the identity of a user in org B,
// while same-org invitations and identity lookups keep working.
func TestCrossOrgInvitationNeverRevealsIdentityInMultiMode(t *testing.T) {
	p := newPairClient(t, strings.Repeat("p", 32))
	victim := p.addUserInOrg(t, "victim-b", "org_b")
	victimDev := victim.createIdentity(t)
	caller := p.addUserInOrg(t, "caller-a", "org_a")
	colleague := p.addUserInOrg(t, "colleague-a", "org_a")
	colleagueDev := colleague.createIdentity(t)
	toMultiMode(t, p.db, "org_staff")

	code, body := status(t, caller.do(t, http.MethodPost, "/api/v1/containers", []byte(`{"kind":"team"}`), true, false))
	if code != http.StatusOK {
		t.Fatalf("create team=%d %s", code, body)
	}
	var c struct{ ID string }
	if err := json.Unmarshal([]byte(body), &c); err != nil {
		t.Fatal(err)
	}
	if code, body := status(t, caller.do(t, http.MethodPost, "/api/v1/containers/"+c.ID+"/invitations", []byte(`{"inviteeID":`+quote(victim.id)+`,"role":"viewer"}`), true, false)); code != http.StatusNotFound || errorCode(t, body) != "not_found" {
		t.Fatalf("cross-org invite in multi mode=%d %s", code, body)
	}
	if code, body := status(t, caller.do(t, http.MethodGet, "/api/v1/users/"+victim.id+"/identity", nil, false, false)); code != http.StatusNotFound || strings.Contains(body, victimDev) {
		t.Fatalf("cross-org identity in multi mode=%d %s", code, body)
	}
	// Pre-existing cross-org pending invitation row must still reveal nothing.
	invID := mint(t, "inv")
	tokenSum := sha256.Sum256([]byte(strings.Repeat("x", 43)))
	if _, err := p.db.Exec(`INSERT INTO invitations(id,container_id,inviter_id,invitee_id,token_hash,role,created_at,expires_at) VALUES(?,?,?,?,?,'viewer','2026-01-01T00:00:00Z','2099-01-01T00:00:00Z')`, invID, c.ID, caller.id, victim.id, hex.EncodeToString(tokenSum[:])); err != nil {
		t.Fatal(err)
	}
	if code, body := status(t, caller.do(t, http.MethodGet, "/api/v1/users/"+victim.id+"/identity", nil, false, false)); code != http.StatusNotFound || strings.Contains(body, victimDev) {
		t.Fatalf("cross-org identity with pre-existing invitation in multi mode=%d %s", code, body)
	}
	// Same-org invitation, identity lookup, and acceptance continue to work.
	code, body = status(t, caller.do(t, http.MethodPost, "/api/v1/containers/"+c.ID+"/invitations", []byte(`{"inviteeID":`+quote(colleague.id)+`,"role":"viewer"}`), true, false))
	if code != http.StatusOK {
		t.Fatalf("same-org invite=%d %s", code, body)
	}
	var inv struct{ ID, Token string }
	if err := json.Unmarshal([]byte(body), &inv); err != nil {
		t.Fatal(err)
	}
	if code, body := status(t, caller.do(t, http.MethodGet, "/api/v1/users/"+colleague.id+"/identity", nil, false, false)); code != http.StatusOK || !strings.Contains(body, colleagueDev) {
		t.Fatalf("same-org invitee identity=%d %s", code, body)
	}
	if code, body := status(t, colleague.do(t, http.MethodPost, "/api/v1/invitations/"+inv.ID+"/accept", []byte(`{"token":`+quote(inv.Token)+`}`), true, false)); code != http.StatusNoContent {
		t.Fatalf("same-org accept=%d %s", code, body)
	}
}

// toMultiMode records multi mode, a staff org and the region (local), as ensureOrgs will in multi
// mode (spec N1, N13);
// handlers and SQL read the mode from these rows.
func toMultiMode(t *testing.T, db *sql.DB, staffOrg string) {
	t.Helper()
	for _, q := range []string{
		`UPDATE server_settings SET value='multi' WHERE key='tenancy_mode'`,
		`INSERT INTO server_settings(key,value,updated_at) VALUES('staff_org_id','` + staffOrg + `','t'),('region','local','t'),('cell:local','','t')`,
		`INSERT INTO orgs(id,status,home_region) VALUES('` + staffOrg + `','active','local') ON CONFLICT(id) DO NOTHING`,
		`UPDATE server_settings SET value=CAST(unixepoch() AS TEXT) WHERE key='` + storage.OrgFeedReadKey + `'`, // as a complete poll leaves it
		`UPDATE orgs SET first_payment_at=1 WHERE id<>'` + staffOrg + `'`,                                       // public links work; TestPublicLinksWaitForTheFirstPayment has the rule
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	ssoSessions(t, db)
}

// ssoSessions makes every test sign-in one through KyIdentity, the only kind multi mode serves.
func ssoSessions(t *testing.T, db *sql.DB) {
	t.Helper()
	if _, err := db.Exec(`UPDATE sessions SET sso_issuer='https://id.example',sso_client_id='kynotes',sso_subject=user_id,sso_app_admin=(SELECT CASE WHEN account_kind='admin' THEN 1 ELSE 0 END FROM users WHERE id=sessions.user_id) WHERE sso_issuer=''`); err != nil {
		t.Fatal(err)
	}
}

// addAdminInOrg creates an administrator account in org and signs it in.
func (p *pairClient) addAdminInOrg(t *testing.T, username, org string) member {
	t.Helper()
	id := mint(t, "usr")
	hash := testAuthSecretHash(t, strings.Repeat("a", 64))
	if _, err := p.db.Exec(`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,role,account_kind,created_at,updated_at,org_id) VALUES(?,?,?,?,?,'admin','admin','now','now',?)`, id, username, hash, base64.StdEncoding.EncodeToString([]byte("0123456789abcdef")), 100000, org); err != nil {
		t.Fatal(err)
	}
	jar, _ := cookiejar.New(nil)
	q := &pairClient{hc: &http.Client{Jar: jar}, db: p.db, url: p.url, root: p.root}
	mintClientSession(t, q, id)
	return member{q, id}
}

// N6: in multi mode an administrator account is an administrator only in the staff org, so a
// customer given kynotes.admin, or an administrator account outside the staff org, is not one.
func TestAdministratorsAreStaffOnlyInMultiMode(t *testing.T) {
	p := newPairClient(t, strings.Repeat("p", 32))
	customerAdmin := p.addAdmin(t, "customer-org-admin") // the default org stands in for a customer org
	toMultiMode(t, p.db, "org_staff")
	staff := p.addAdminInOrg(t, "staff-admin", "org_staff")
	if code, body := status(t, staff.do(t, http.MethodGet, "/api/v1/admin/users?org="+storage.DefaultOrgID, nil, false, false)); code != http.StatusOK {
		t.Fatalf("staff admin=%d %s", code, body)
	}
	if code, body := status(t, customerAdmin.do(t, http.MethodGet, "/api/v1/admin/users", nil, false, false)); code != http.StatusForbidden || errorCode(t, body) != "forbidden" {
		t.Fatalf("customer-org admin=%d %s", code, body)
	}
	// Single mode is unchanged: the same account is an administrator there.
	if _, err := p.db.Exec(`UPDATE server_settings SET value='single' WHERE key='tenancy_mode'`); err != nil {
		t.Fatal(err)
	}
	if code, body := status(t, customerAdmin.do(t, http.MethodGet, "/api/v1/admin/users", nil, false, false)); code != http.StatusOK {
		t.Fatalf("single mode admin=%d %s", code, body)
	}
}
