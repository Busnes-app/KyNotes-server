package httpapi

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/auth"
)

// roleChange is an administrator (stepped up) and a second administrator account whose session
// outlives the edits; both backends.
func roleChange(t *testing.T) (actor, target member) {
	t.Helper()
	p := newPairClient(t, strings.Repeat("p", 32))
	actor = p.addAdmin(t, "ops")
	actor.stepUp(t)
	return actor, p.addAdmin(t, "ops-two")
}

func editAccount(t *testing.T, actor member, id, role string, quota string) (int, string) {
	t.Helper()
	return setAccount(t, actor, id, role, "active", quota)
}

func setAccount(t *testing.T, actor member, id, role, state, quota string) (int, string) {
	t.Helper()
	return status(t, actor.do(t, http.MethodPatch, "/api/v1/admin/users/"+id, []byte(`{"role":"`+role+`","status":"`+state+`","quotaBytes":`+quota+`}`), true, false))
}

// adminRead is the target's own session asking for an administrator list.
func adminRead(t *testing.T, target member) int {
	t.Helper()
	code, _ := status(t, target.do(t, http.MethodGet, "/api/v1/admin/users", nil, false, false))
	return code
}

// A session that outlived a demotion must not regain the grant when it comes back: lowering and
// raising a role each end the account's sessions, in the same transaction as the change.
func TestLoweringAndRaisingARoleEndsTheOldSession(t *testing.T) {
	actor, target := roleChange(t)
	if code := adminRead(t, target); code != http.StatusOK {
		t.Fatalf("before: %d", code)
	}
	if code, out := editAccount(t, actor, target.id, "user", "0"); code != http.StatusNoContent {
		t.Fatalf("lower=%d %s", code, out)
	}
	if code := adminRead(t, target); code != http.StatusUnauthorized {
		t.Fatalf("old session after lowering=%d, want 401", code)
	}
	mintClientSession(t, target.pairClient, target.id) // signed in again while lowered
	if code := adminRead(t, target); code != http.StatusForbidden {
		t.Fatalf("lowered session=%d, want 403", code)
	}
	if code, out := editAccount(t, actor, target.id, "admin", "0"); code != http.StatusNoContent {
		t.Fatalf("raise=%d %s", code, out)
	}
	if code := adminRead(t, target); code != http.StatusUnauthorized {
		t.Fatalf("session from before the raise=%d, want 401", code)
	}
	var live int
	if err := target.db.QueryRow(`SELECT COUNT(*) FROM sessions WHERE user_id=? AND revoked_at=''`, target.id).Scan(&live); err != nil || live != 0 {
		t.Fatalf("live sessions=%d %v", live, err)
	}
	// A local account has no single sign-on subject: no login cutoff is written for it.
	var cutoffs int
	if err := target.db.QueryRow(`SELECT COUNT(*) FROM sso_login_cutoffs`).Scan(&cutoffs); err != nil || cutoffs != 0 {
		t.Fatalf("cutoffs=%d %v", cutoffs, err)
	}
}

// Raising a role ends a session signed in without it; a single sign-on account's earlier login
// proofs are cut off too.
func TestRaisingARoleEndsTheOldSessionAndCutsOffSSOProofs(t *testing.T) {
	actor, target := roleChange(t)
	if _, err := target.db.Exec(`UPDATE users SET role='user',sso_issuer='https://id.example',sso_subject='sub-two' WHERE id=?`, target.id); err != nil {
		t.Fatal(err)
	}
	if code := adminRead(t, target); code != http.StatusForbidden {
		t.Fatalf("before: %d, want 403", code)
	}
	if code, out := editAccount(t, actor, target.id, "admin", "0"); code != http.StatusNoContent {
		t.Fatalf("raise=%d %s", code, out)
	}
	if code := adminRead(t, target); code != http.StatusUnauthorized {
		t.Fatalf("old session after the raise=%d, want 401", code)
	}
	var cutoffs int
	if err := target.db.QueryRow(`SELECT COUNT(*) FROM sso_login_cutoffs WHERE issuer='https://id.example' AND subject='sub-two'`).Scan(&cutoffs); err != nil || cutoffs != 1 {
		t.Fatalf("cutoffs=%d %v", cutoffs, err)
	}
}

// An edit that keeps the role (the quota here) keeps the account's sessions.
func TestAnEditThatKeepsTheRoleKeepsTheSession(t *testing.T) {
	actor, target := roleChange(t)
	if code, out := editAccount(t, actor, target.id, "admin", "1048576"); code != http.StatusNoContent {
		t.Fatalf("edit=%d %s", code, out)
	}
	if code := adminRead(t, target); code != http.StatusOK {
		t.Fatalf("session after a same-role edit=%d, want 200", code)
	}
}

// When ending the sessions fails, the role change does not happen either.
func TestARoleChangeRollsBackWhenItsSessionsCannotEnd(t *testing.T) {
	actor, target := roleChange(t)
	refuseTrigger(t, target.db, "refuse_session_end", "BEFORE UPDATE", "sessions", "NEW.user_id='"+target.id+"'", "sessions_stuck")
	if code, _ := editAccount(t, actor, target.id, "user", "0"); code != http.StatusInternalServerError {
		t.Fatalf("lower with stuck sessions=%d, want 500", code)
	}
	var role string
	if err := target.db.QueryRow(`SELECT role FROM users WHERE id=?`, target.id).Scan(&role); err != nil || role != "admin" {
		t.Fatalf("role=%q %v, want admin", role, err)
	}
	dropTrigger(t, target.db, "refuse_session_end", "sessions")
	if code := adminRead(t, target); code != http.StatusOK {
		t.Fatalf("session after the rolled-back change=%d, want 200", code)
	}
}

// A single sign-on sign-in still in flight when its account is disabled must not open a session
// once the account is enabled again with the same role: disabling also cuts off the account's
// earlier login proofs (sso_login_cutoffs), as a role change does. A later proof still signs in.
func TestReEnablingAnSSOAccountRefusesAProofFromBeforeItWasDisabled(t *testing.T) {
	actor, target := roleChange(t)
	for _, q := range []string{
		`UPDATE users SET sso_issuer='https://id.example',sso_subject='sub-two' WHERE id='` + target.id + `'`,
		`INSERT INTO server_settings(key,value,updated_at) VALUES('sso_enabled','true','t'),('sso_issuer_url','https://id.example','t'),('sso_client_id','kynotes','t') ON CONFLICT(key) DO UPDATE SET value=excluded.value`,
	} {
		if _, err := target.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	proof := func(at time.Time, sid string) error {
		identity := auth.SSOIdentity{Issuer: "https://id.example", ClientID: "kynotes", Subject: "sub-two", SessionID: sid, IssuedAt: at, LoginExpires: time.Now().Add(time.Minute)}
		_, err := auth.MintSSOSession(t.Context(), target.db, httptest.NewRecorder(), target.id, identity, true, "re-enable")
		return err
	}
	pending := time.Now().Add(-time.Second) // authenticated at KyIdentity, not yet back here
	if err := proof(pending, "sid-check"); err != nil {
		t.Fatalf("the proof signs in before any change: %v", err)
	}
	for _, state := range []string{"disabled", "active"} {
		if code, out := setAccount(t, actor, target.id, "admin", state, "0"); code != http.StatusNoContent {
			t.Fatalf("%s=%d %s", state, code, out)
		}
	}
	if err := proof(pending, "sid-pending"); !errors.Is(err, auth.ErrSSOLoginRejected) {
		t.Fatalf("a proof from before the disable after re-enabling: %v, want rejected", err)
	}
	var cutoff int64
	if err := target.db.QueryRow(`SELECT revoked_before FROM sso_login_cutoffs WHERE issuer='https://id.example' AND subject='sub-two'`).Scan(&cutoff); err != nil {
		t.Fatal(err)
	}
	if err := proof(time.Unix(cutoff+1, 0), "sid-later"); err != nil {
		t.Fatalf("a proof after the cutoff: %v", err)
	}
}

// An account edit and its audit row commit together: when the row cannot be written, the edit
// answers the generic 500 and nothing changes, sessions included.
func TestAnAccountEditRollsBackWhenItsAuditCannotBeWritten(t *testing.T) {
	actor, target := roleChange(t)
	refuseTrigger(t, target.db, "refuse_edit_audit", "BEFORE INSERT", "audit_events", "NEW.event='admin.user.update'", "audit_stuck")
	if code, out := setAccount(t, actor, target.id, "user", "disabled", "1048576"); code != http.StatusInternalServerError || strings.Contains(out, "audit_stuck") {
		t.Fatalf("edit with a stuck audit=%d %s, want a generic 500", code, out)
	}
	var role, state string
	var quota int64
	if err := target.db.QueryRow(`SELECT role,status,quota_bytes FROM users WHERE id=?`, target.id).Scan(&role, &state, &quota); err != nil || role != "admin" || state != "active" || quota != 0 {
		t.Fatalf("account=%s %s %d %v, want unchanged", role, state, quota, err)
	}
	if code := adminRead(t, target); code != http.StatusOK {
		t.Fatalf("session after the rolled-back edit=%d, want 200", code)
	}
	dropTrigger(t, target.db, "refuse_edit_audit", "audit_events")
	if code, out := editAccount(t, actor, target.id, "admin", "1048576"); code != http.StatusNoContent {
		t.Fatalf("edit=%d %s", code, out)
	}
	var rows int
	if err := target.db.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE event='admin.user.update' AND object_id=?`, target.id).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("audit rows=%d %v, want 1", rows, err)
	}
}
