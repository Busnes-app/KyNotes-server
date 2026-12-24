package httpapi

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
)

// event sends a directory event about a person as KyIdentity signs it and returns its status.
func (p *pauseFixture) event(id, kind, subject, org string, version int64, active bool, reason string) string {
	p.t.Helper()
	body := directoryPayload(subject, subject, version, active)
	body["org_id"] = org
	if reason != "" {
		body["ky_reason"] = reason
	}
	res := sendDirectory(p.t, p.router, "/api/v1/sync/events", p.settings.Load().HMACSecret, id, kind, body)
	var out struct{ Status string }
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &out) != nil {
		p.t.Fatalf("%s: %d %s", id, res.Code, res.Body)
	}
	return out.Status
}

// fence is the stored directory state of a person, or "" without one.
func (p *pauseFixture) fence(subject string) (out string) {
	p.t.Helper()
	if err := p.db.QueryRow(`SELECT COALESCE((SELECT 'revision '||CAST(revision AS TEXT)||' active '||CAST(active AS TEXT)||' cutoff '||CAST(revoked_before AS TEXT) FROM sso_directory_state WHERE subject=?),'')`, subject).Scan(&out); err != nil {
		p.t.Fatal(err)
	}
	return out
}

// KyIdentity holds everything behind a reset that was refused, so each one is answered 200. The event
// itself ends nothing, disables nobody and lets no phone erase: KyIdentity's logouts end the sign-ins.
func TestAnMFAResetIsAcceptedAndChangesNothing(t *testing.T) {
	p := newPauseFixture(t)
	step := func(want, fence, id, org string, version int64, active bool, reason string) {
		t.Helper()
		if got := p.event(id, "user.mfa_reset", "ann", org, version, active, reason); got != want {
			t.Fatalf("%s: %s, want %s", id, got, want)
		}
		if got := p.fence("ann"); got != fence {
			t.Fatalf("%s: stored %q, want %q", id, got, fence)
		}
		p.works(id)
	}
	step("ignored", "", "before any other event", "org_a", 1, true, "")
	if got := p.event("evt-2", "user.updated", "ann", "org_a", 2, true, ""); got != "applied" {
		t.Fatalf("update: %s", got)
	}
	step("applied", "revision 3 active 1 cutoff 0", "reset", "org_a", 3, true, "")
	step("already_applied", "revision 3 active 1 cutoff 0", "reset", "org_a", 3, true, "")
	if n := count(t, p.db, `SELECT count(*) FROM audit_events WHERE event='directory.apply' AND reason_code LIKE 'revision=3,mfa_reset%'`); n != 1 {
		t.Fatalf("%d audit records of the reset, want 1", n)
	}
	step("applied", "revision 5 active 1 cutoff 0", "reset", "org_a", 5, true, "") // sent again after an unknown outcome
	step("ignored", "revision 5 active 1 cutoff 0", "older", "org_a", 4, true, "")
	step("ignored", "revision 5 active 1 cutoff 0", "same version, other content", "org_a", 5, false, "")
	step("ignored", "revision 5 active 1 cutoff 0", "another organisation", "org_staff", 6, true, "")
	step("ignored", "revision 5 active 1 cutoff 0", "no organisation", "", 6, true, "")
	if n := count(t, p.db, `SELECT count(*) FROM audit_events WHERE event='sso.webhook_org_mismatch' AND outcome='denied'`); n != 2 {
		t.Fatalf("%d refusals of another organisation audited, want 2", n)
	}
	// KyIdentity calls the person inactive when it finds them so as it sends the reset.
	step("applied", "revision 6 active 1 cutoff 0", "inactive", "org_a", 6, false, "access_ended")
	step("applied", "revision 7 active 1 cutoff 0", "paused", "org_a", 7, false, "org_not_active")

	if res := sendDirectory(t, p.router, "/api/v1/sync/events", "another secret of the same length", "forged", "user.mfa_reset", directoryPayload("ann", "ann", 8, true)); res.Code != 401 {
		t.Fatalf("forged reset: %d %s", res.Code, res.Body)
	}
}

func TestAnMFAResetHoldsUpNothingBehindIt(t *testing.T) {
	p := newPauseFixture(t)
	signIn := func(want int) *httptest.ResponseRecorder {
		t.Helper()
		pastCutoff()
		res := p.signInWith("ann", map[string]any{"org_id": "org_a", "sid": "sid-again"})
		if res.Code != want {
			t.Fatalf("sign-in: %d %s, want %d", res.Code, res.Body, want)
		}
		return res
	}
	for i, e := range []struct {
		kind   string
		active bool
	}{{"user.updated", true}, {"user.mfa_reset", true}, {"user.updated", false}, {"user.mfa_reset", true}} {
		if got := p.event(string(rune('a'+i)), e.kind, "ann", "org_a", int64(i+1), e.active, ""); got != "applied" {
			t.Fatalf("event %d: %s", i, got)
		}
	}
	signIn(403) // a reset that says active enables nobody
	if got := p.event("back", "user.updated", "ann", "org_a", 5, true, ""); got != "applied" {
		t.Fatalf("active: %s", got)
	}
	p.cookies = liveCookies(signIn(302))
	if code := p.protected(p.cookies); code != 204 {
		t.Fatalf("after signing in again: %d", code)
	}
}

func TestAnMFAResetOfAnUnknownPersonCreatesNothing(t *testing.T) {
	p := newPauseFixture(t)
	if got := p.event("stranger", "user.mfa_reset", "zoe", "org_a", 1, true, ""); got != "ignored" {
		t.Fatalf("stranger: %s", got)
	}
	if n := count(t, p.db, `SELECT count(*) FROM users WHERE sso_subject='zoe'`); n != 0 || p.fence("zoe") != "" {
		t.Fatalf("%d accounts, state %q", n, p.fence("zoe"))
	}
	// One removed before they ever came stays removed.
	if got := p.event("removed", "user.deleted", "zoe", "org_a", 2, false, ""); got != "applied" {
		t.Fatalf("removal: %s", got)
	}
	before := p.fence("zoe")
	if got := p.event("late", "user.mfa_reset", "zoe", "org_a", 3, true, ""); got != "applied" {
		t.Fatalf("late reset: %s", got)
	}
	if got, want := p.fence("zoe"), "revision 3"+before[len("revision 2"):]; got != want {
		t.Fatalf("a reset moved the removal: %q, want %q", got, want)
	}
	p.signInWith("zoe", map[string]any{"org_id": "org_a"})
	if n := count(t, p.db, `SELECT count(*) FROM users WHERE sso_subject='zoe'`); n != 0 {
		t.Fatal("the reset let somebody back in who had been removed")
	}
}
