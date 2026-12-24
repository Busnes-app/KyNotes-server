package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// hostedDirectory is a multi-tenant fixture with two customer organizations and the directory's secret.
func hostedDirectory(t *testing.T) (*logoutFixture, func(id, kind string, payload map[string]any) *httptest.ResponseRecorder) {
	t.Helper()
	f := newLogoutFixture(t)
	settings := f.settings.Load()
	settings.HMACSecret = strings.Repeat("s", 32)
	if err := f.settings.Save(settings); err != nil {
		t.Fatal(err)
	}
	toMultiMode(t, f.db, "org_staff")
	for _, q := range []string{
		`UPDATE server_settings SET value='eu' WHERE key='region'`,
		`INSERT INTO server_settings(key,value,updated_at) VALUES('cell:eu','','')`,
		`INSERT INTO orgs(id,status,home_region) VALUES('org_a','active','eu'),('org_b','active','eu')`,
		`INSERT INTO org_pool(org_id,ceiling_bytes,expires_at) VALUES('org_a',1000000,'2999-01-01T00:00:00Z')`,
	} {
		if _, err := f.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	return f, func(id, kind string, payload map[string]any) *httptest.ResponseRecorder {
		t.Helper()
		return sendDirectory(t, f.router, "/api/v1/sync/events", settings.HMACSecret, id, kind, payload)
	}
}

// The directory frees a deleted person's username at once, and the same person may come back under it
// with a new ID. They then get an empty account of their own, in whichever organization. The deleted
// one keeps its content and its place in shared notebooks, as "Former member".
func TestADeletedPersonsUsernameIsFree(t *testing.T) {
	for _, tc := range []struct{ kind, org string }{
		{"user.deleted", "org_a"}, {"user.deleted", "org_b"}, {"user.erased", "org_a"}, {"user.erased", "org_b"},
	} {
		t.Run(tc.kind+" "+tc.org, func(t *testing.T) {
			f, send := hostedDirectory(t)
			const name = "anna@example.com"
			signIn := func(subject, name, org string) *httptest.ResponseRecorder {
				t.Helper()
				return f.signInWith(subject, map[string]any{"org_id": org, "preferred_username": name})
			}
			cookies := func(res *httptest.ResponseRecorder) []*http.Cookie {
				t.Helper()
				if res.Code != 302 {
					t.Fatalf("sign-in: %d %s", res.Code, res.Body)
				}
				return res.Result().Cookies()
			}
			event := func(kind, username string, version int64, active bool) {
				t.Helper()
				p := directoryPayload("anna-1", username, version, active)
				p["org_id"] = "org_a"
				if res := send("e"+strconv.FormatInt(version, 10), kind, p); res.Code != 200 {
					t.Fatalf("%s v%d: %d %s", kind, version, res.Code, res.Body)
				}
			}
			get := func(who []*http.Cookie, path string) (int, string) {
				t.Helper()
				res := f.send(withCookies(httptest.NewRequest(http.MethodGet, path, nil), who))
				return res.Code, res.Body.String()
			}
			row := func(subject string) (id, username, status string) {
				t.Helper()
				if err := f.db.QueryRow(`SELECT id,username,status FROM users WHERE sso_subject=?`, subject).Scan(&id, &username, &status); err != nil {
					t.Fatalf("%s: %v", subject, err)
				}
				return
			}
			ShareLinkRoutes(f.router.(*http.ServeMux), f.db, nil, config.Defaults().Limits)
			share := func(who []*http.Cookie) string {
				t.Helper()
				body := fmt.Sprintf(`{"ciphertext":%q,"expiresAt":%q}`, strings.Repeat("A", 32), time.Now().Add(MaxShareLinkLifetime-time.Hour).UTC().Format(time.RFC3339))
				res := f.send(withCookies(httptest.NewRequest(http.MethodPost, "/api/v1/share-links", strings.NewReader(body)), who))
				var link struct{ Token string }
				if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &link) != nil {
					t.Fatalf("share: %d %s", res.Code, res.Body)
				}
				return "/api/v1/share-links/" + link.Token
			}
			links := map[string]string{"anna's": share(cookies(signIn("anna-1", name, "org_a")))}
			ben := cookies(signIn("ben", "ben", "org_a"))
			links["ben's"] = share(ben)
			opens := func(when string, want map[string]int) { // without a sign-in
				t.Helper()
				for whose, code := range want {
					if res := f.send(httptest.NewRequest(http.MethodGet, links[whose], nil)); res.Code != code {
						t.Fatalf("%s, %s link: %d, want %d", when, whose, res.Code, code)
					}
				}
			}
			anna, _, _ := row("anna-1")
			benID, _, _ := row("ben")
			for _, q := range []string{
				`INSERT INTO containers(id,kind,owner_user_id,created_at,updated_at,org_id) VALUES('cnt_team','team','` + anna + `','t','t','org_a'),('cnt_own','workbook','` + anna + `','t','t','org_a')`,
				`INSERT INTO memberships(id,container_id,user_id,role,created_at) VALUES('m1','cnt_team','` + anna + `','owner','t'),('m2','cnt_team','` + benID + `','editor','t'),('m3','cnt_own','` + anna + `','owner','t')`,
				`INSERT INTO objects(id,container_id,kind,change_seq,created_at,updated_at) VALUES('obj_1','cnt_team','page',1,'t','t')`,
				`INSERT INTO comments(id,object_id,container_id,author_user_id,body_ciphertext,key_generation,change_seq,created_at) VALUES('com_1','obj_1','cnt_team','` + anna + `',X'01',1,1,'t')`,
			} {
				if _, err := f.db.Exec(q); err != nil {
					t.Fatalf("%s: %v", q, err)
				}
			}
			// shown is the name Ben sees for anna among the members and at their comment ("" when neither lists them).
			shown := func() string {
				t.Helper()
				var names []string
				for _, path := range []string{"/api/v1/containers/cnt_team/members", "/api/v1/objects/obj_1/comments"} {
					code, body := get(ben, path)
					var rows []struct{ UserID, AuthorUserID, Username string }
					if code != 200 || json.Unmarshal([]byte(body), &rows) != nil {
						t.Fatalf("%s: %d %s", path, code, body)
					}
					for _, r := range rows {
						if r.UserID == anna || r.AuthorUserID == anna {
							names = append(names, r.Username)
						}
					}
				}
				return strings.Join(slices.Compact(names), "|")
			}

			// Disabled, the app switched off or lost, and enabled again: the same name and the same notebooks.
			for i, reason := range []string{"", "access_ended", "org_not_active", "something new"} {
				p := directoryPayload("anna-1", name, int64(10+i), false)
				p["org_id"] = "org_a"
				if reason != "" {
					p["ky_reason"] = reason
				}
				if res := send("off"+strconv.Itoa(i), "user.updated", p); res.Code != 200 {
					t.Fatalf("%q: %d %s", reason, res.Code, res.Body)
				}
				if _, username, status := row("anna-1"); username != name || status == "active" || shown() != name {
					t.Fatalf("%q: %s %s, shown as %q", reason, username, status, shown())
				}
				opens("disabled "+reason, map[string]int{"anna's": 200})
			}
			event("user.updated", name, 19, true)
			pastCutoff() // a sign-in begun in the disabling's own second is refused
			back := cookies(signIn("anna-1", name, "org_a"))
			if code, body := get(back, "/api/v1/containers/cnt_own/members"); code != 200 {
				t.Fatalf("after a disabling and an enabling: %d %s", code, body)
			}

			// The new account signs in before the deletion has arrived: refused, and nothing is made.
			if res := signIn("anna-2", name, tc.org); res.Code != 403 || errorCode(t, res.Body.String()) != "account_link_required" {
				t.Fatalf("before the deletion: %d %s", res.Code, res.Body)
			}
			event(tc.kind, "", 23, false)
			if _, username, _ := row("anna-1"); username != "removed:"+anna || shown() != "Former member" {
				t.Fatalf("a deletion left the username %q, shown as %q", username, shown())
			}
			opens("deleted", map[string]int{"anna's": 404, "ben's": 200})
			again := cookies(signIn("anna-2", name, tc.org))
			newID, username, status := row("anna-2")
			if newID == anna || username != name || status != "active" {
				t.Fatalf("the new account: %s %s %s", newID, username, status)
			}
			for _, path := range []string{"/api/v1/containers/cnt_own/members", "/api/v1/containers/cnt_team/members", "/api/v1/me/identity"} {
				if code, body := get(again, path); code != 404 {
					t.Fatalf("the new account reads %s: %d %s", path, code, body)
				}
			}

			// The deletion again, and one that still names the person: the new account keeps its name.
			event(tc.kind, "", 23, false)
			event(tc.kind, name, 24, false)
			event("user.updated", name, 25, false)
			event("user.updated", "another name", 26, false)
			if _, username, _ := row("anna-1"); username != "removed:"+anna {
				t.Fatalf("a repeated deletion renamed the old account to %q", username)
			}
			if _, username, status := row("anna-2"); username != name || status != "active" {
				t.Fatalf("a repeated deletion changed the new account: %s %s", username, status)
			}
			if tc.kind != "user.erased" {
				return
			}
			// The erasure's second half still finds the account under its new name.
			event("user.erased", "", 27, false)
			if err := storage.EraseMembers(t.Context(), f.db); err != nil {
				t.Fatal(err)
			}
			var left int
			if err := f.db.QueryRow(`SELECT (SELECT count(*) FROM containers WHERE id='cnt_own')+(SELECT count(*) FROM memberships WHERE user_id=?)+(SELECT count(*) FROM comments WHERE author_user_id=? AND deleted_at='')+(SELECT count(*) FROM users WHERE id=? AND (sso_subject<>'' OR auth_secret_hash<>''))`, anna, anna, anna).Scan(&left); err != nil || left != 0 {
				t.Fatalf("%d rows of the erased account are left (%v)", left, err)
			}
			if _, username, status := row("anna-2"); username != name || status != "active" {
				t.Fatalf("the erasure changed the new account: %s %s", username, status)
			}
		})
	}
}

// An erasure that names another organization deletes nothing, but the person is gone: their username is free too.
func TestAnErasureForAnotherOrgFreesTheUsername(t *testing.T) {
	f, send := hostedDirectory(t)
	signIn := func(subject string) int {
		t.Helper()
		return f.signInWith(subject, map[string]any{"org_id": "org_a", "preferred_username": "anna"}).Code
	}
	if code := signIn("anna-1"); code != 302 {
		t.Fatal(code)
	}
	if _, err := f.db.Exec(`INSERT INTO sealed_share_links(id,token_hash,ciphertext,expires_at,created_at,owner_user_id,org_id) SELECT 'shl_1','h',X'01','2999-01-01T00:00:00Z','t',id,org_id FROM users WHERE sso_subject='anna-1'`); err != nil {
		t.Fatal(err)
	}
	p := directoryPayload("anna-1", "", 1, false)
	p["org_id"] = "org_b"
	if res := send("e1", "user.erased", p); res.Code != 200 {
		t.Fatalf("%d %s", res.Code, res.Body)
	}
	var kept bool
	if err := f.db.QueryRow(`SELECT username='removed:'||id AND status='disabled' AND NOT EXISTS (SELECT 1 FROM sealed_share_links WHERE expires_at>?) FROM users WHERE sso_subject='anna-1'`, time.Now().UTC().Format(time.RFC3339)).Scan(&kept); err != nil || !kept {
		t.Fatalf("not kept, disabled and renamed, its links ended: %v", err)
	}
	if code := signIn("anna-2"); code != 302 {
		t.Fatalf("the new account: %d", code)
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// A share request that was already running when its person was deleted makes no link.
func TestADeletionStopsAShareThatIsRunning(t *testing.T) {
	f, send := hostedDirectory(t)
	ShareLinkRoutes(f.router.(*http.ServeMux), f.db, nil, config.Defaults().Limits)
	in := f.signInWith("anna-1", map[string]any{"org_id": "org_a", "preferred_username": "anna"})
	if in.Code != 302 {
		t.Fatal(in.Code)
	}
	body := strings.NewReader(fmt.Sprintf(`{"ciphertext":%q,"expiresAt":%q}`, strings.Repeat("A", 32), time.Now().Add(time.Hour).UTC().Format(time.RFC3339)))
	deleted := 0
	res := f.send(withCookies(httptest.NewRequest(http.MethodPost, "/api/v1/share-links", readerFunc(func(p []byte) (int, error) {
		if deleted == 0 { // the session was accepted, the body is still on its way
			d := directoryPayload("anna-1", "", 1, false)
			d["org_id"] = "org_a"
			deleted = send("e1", "user.deleted", d).Code
		}
		return body.Read(p)
	})), in.Result().Cookies()))
	var links int
	if err := f.db.QueryRow(`SELECT count(*) FROM sealed_share_links`).Scan(&links); err != nil || deleted != 200 || res.Code != 401 || links != 0 {
		t.Fatalf("deletion %d, share %d %s, %d links (%v)", deleted, res.Code, res.Body, links, err)
	}
}

// Nobody can take the name a deleted person's account gets, so a deletion always finds it free. IDs are
// no secret: the bare ID is an ordinary username, and somebody who has it stops no deletion.
func TestTheNameOfADeletedAccountIsReserved(t *testing.T) {
	f, send := hostedDirectory(t)
	signIn := func(subject, name, org string, extra ...any) *httptest.ResponseRecorder {
		t.Helper()
		claims := map[string]any{"org_id": org, "preferred_username": name}
		for i := 0; i < len(extra); i += 2 {
			claims[extra[i].(string)] = extra[i+1]
		}
		return f.signInWith(subject, claims)
	}
	event := func(subject, kind, name string, version int64, active bool) *httptest.ResponseRecorder {
		t.Helper()
		p := directoryPayload(subject, name, version, active)
		p["org_id"] = "org_a"
		return send(subject+strconv.FormatInt(version, 10), kind, p)
	}
	row := func(subject string) (id, username, status string) {
		t.Helper()
		if err := f.db.QueryRow(`SELECT id,username,status FROM users WHERE sso_subject=?`, subject).Scan(&id, &username, &status); err != nil {
			t.Fatalf("%s: %v", subject, err)
		}
		return
	}
	for _, s := range []string{"anna", "ben"} {
		if res := signIn(s, s, "org_a"); res.Code != 302 {
			t.Fatalf("%s: %d %s", s, res.Code, res.Body)
		}
	}
	anna, _, _ := row("anna")
	reserved := "Removed:" + anna
	if res := event("ben", "user.updated", reserved, 1, true); res.Code != 422 || errorCode(t, res.Body.String()) != "username_conflict" {
		t.Fatalf("a rename: %d %s", res.Code, res.Body)
	}
	for subject, org := range map[string]string{"cleo": "org_a", "staff": "org_staff"} {
		res := signIn(subject, reserved, org, "roles", []string{"kynotes.admin"})
		if n := f.count(`SELECT count(*) FROM users WHERE sso_subject=?`, subject); n != 0 || res.Code == 500 {
			t.Fatalf("%s signed up under a reserved name: %d", subject, res.Code)
		}
	}
	// A disabling is applied whatever name it brings, and keeps the one here.
	if res := event("ben", "user.updated", reserved, 2, false); res.Code != 200 {
		t.Fatalf("a disabling: %d %s", res.Code, res.Body)
	}
	if _, username, status := row("ben"); username != "ben" || status != "disabled" {
		t.Fatalf("a disabling: %s %s", username, status)
	}
	if res := event("ben", "user.updated", anna, 3, true); res.Code != 200 {
		t.Fatalf("the bare ID as a name: %d %s", res.Code, res.Body)
	}
	if res := event("anna", "user.erased", "", 4, false); res.Code != 200 {
		t.Fatalf("the deletion: %d %s", res.Code, res.Body)
	}
	if err := storage.EraseMembers(t.Context(), f.db); err != nil {
		t.Fatal(err)
	}
	if n := f.count(`SELECT count(*) FROM users WHERE id=? AND username='removed:'||id AND auth_secret_hash=''`, anna); n != 1 {
		t.Fatal("the erasure did not finish")
	}
}

// Administration pages show a deleted person by the same words, in both modes.
func TestAdministrationShowsAFormerMember(t *testing.T) {
	tm := newTeam(t)
	admin := tm.owner.addAdmin(t, "root")
	if _, err := tm.owner.db.Exec(`UPDATE users SET username='removed:'||id WHERE id=?`, pairUser); err != nil {
		t.Fatal(err)
	}
	shown := func(who member, path string) {
		t.Helper()
		code, body := status(t, who.do(t, http.MethodGet, path, nil, false, false))
		var rows []struct{ ID, Username, OwnerUserID, OwnerUsername string }
		if code != 200 || json.Unmarshal([]byte(body), &rows) != nil {
			t.Fatalf("%s: %d %s", path, code, body)
		}
		former, others := 0, 0
		for _, r := range rows {
			switch isFormer := r.Username+r.OwnerUsername == "Former member"; {
			case isFormer != (r.ID == pairUser || r.OwnerUserID == pairUser):
				t.Fatalf("%s: %+v", path, r)
			case isFormer:
				former++
			default:
				others++
			}
		}
		if former != 1 || path != "/api/v1/admin/teams" && others == 0 {
			t.Fatalf("%s: %s", path, body)
		}
	}
	shown(admin, "/api/v1/admin/users")
	shown(admin, "/api/v1/admin/teams")
	toMultiMode(t, tm.owner.db, "org_staff")
	shown(tm.owner.addAdminInOrg(t, "staff", "org_staff"), "/api/v1/admin/users?org="+storage.DefaultOrgID)
}

// KyIdentity repeats an event it got no answer for, so an old one may arrive late, twice, or together
// with a newer one. What the newest says always stands at the end.
func TestDirectoryEventsRepeatedLateAndAtOnce(t *testing.T) {
	f, post := hostedDirectory(t)
	for _, s := range []string{"alice", "bob"} {
		if res := f.signInWith(s, map[string]any{"org_id": "org_a"}); res.Code != 302 {
			t.Fatalf("%s sign-in: %d %s", s, res.Code, res.Body)
		}
	}
	state := func(subject string) string {
		s := "none"
		_ = f.db.QueryRow(`SELECT status FROM users WHERE sso_subject=?`, subject).Scan(&s)
		return s
	}
	// send returns nothing to stop the test on: it also runs beside others.
	send := func(kind, id, sub string, active bool, version int64, want ...int) {
		t.Helper()
		p := directoryPayload(sub, sub, version, active)
		p["org_id"] = "org_a"
		if res := post(id, kind, p); !slices.Contains(want, res.Code) {
			t.Errorf("%s: %d %s, want %v", id, res.Code, res.Body, want)
		}
	}
	is := func(what, sub, want string) {
		t.Helper()
		if got := state(sub); got != want {
			t.Errorf("%s: %q, want %q", what, got, want)
		}
	}
	send("user.updated", "e10", "alice", true, 10, 200)
	send("user.updated", "e10", "alice", true, 10, 200)
	is("a repeat", "alice", "active")
	send("user.updated", "e12", "alice", false, 12, 200)
	send("user.updated", "e11", "alice", true, 11, 422)
	is("a late update", "alice", "disabled")
	send("user.updated", "e20", "alice", true, 20, 200)
	send("user.mfa_reset", "r21", "alice", true, 21, 200)
	send("user.updated", "e22", "alice", false, 22, 200)
	send("user.mfa_reset", "r21", "alice", false, 23, 200) // moved behind the disabling
	is("a moved reset", "alice", "disabled")
	send("user.updated", "e24", "alice", true, 24, 200)
	is("enabled again", "alice", "active")
	send("user.updated", "n31", "newbie", false, 31, 200)
	send("user.created", "n30", "newbie", true, 30, 422)
	is("a late create after a disabling", "newbie", "none")
	send("user.erased", "x30", "bob", false, 30, 200)
	send("user.updated", "x29", "bob", true, 29, 422)
	is("a late update after an erasure", "bob", "erased")
	send("user.erased", "y30", "zed", false, 30, 200)
	send("user.created", "y29", "zed", true, 29, 422)
	is("a late create after an erasure", "zed", "none")
	// A first attempt still runs while its repeat and something newer arrive.
	for round := range int64(40) {
		v := 1000 + 10*round
		id := func(k string) string { return fmt.Sprintf("%s-%d", k, round) }
		send("user.updated", id("on"), "alice", true, v, 200)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for _, event := range []func(){
			func() { send("user.updated", id("old"), "alice", true, v+1, 200, 422) }, // applied, or refused as stale
			func() { send("user.updated", id("old"), "alice", true, v+1, 200, 422) },
			func() { send("user.updated", id("new"), "alice", false, v+2, 200) },
		} {
			wg.Go(func() { <-start; event() })
		}
		close(start)
		wg.Wait()
		is(id("at once"), "alice", "disabled")
		send("user.updated", id("new"), "alice", false, v+2, 200)
		is(id("repeated"), "alice", "disabled")
	}
}

// Somebody the directory has ended before their first sign-in is refused with that reason and gets
// no account; enabled again, they get one.
func TestSomebodyDisabledBeforeTheirFirstSignIn(t *testing.T) {
	f, send := hostedDirectory(t)
	signIn := func() *httptest.ResponseRecorder {
		t.Helper()
		return f.signInWith("cleo-1", map[string]any{"org_id": "org_a", "preferred_username": "cleo"})
	}
	event := func(version int64, active bool, org string, code int, status string) {
		t.Helper()
		p := directoryPayload("cleo-1", "cleo", version, active)
		if org != "" {
			p["org_id"] = org
		}
		res := send(fmt.Sprintf("c%d%t", version, active), "user.updated", p)
		if res.Code != code || !strings.Contains(res.Body.String(), `"`+status+`"`) {
			t.Fatalf("v%d: %d %s, want %d %s", version, res.Code, res.Body, code, status)
		}
	}
	refused := func(when string) {
		t.Helper()
		if res := signIn(); res.Code != 403 || errorCode(t, res.Body.String()) != "account_disabled" {
			t.Fatalf("%s: %d %s", when, res.Code, res.Body)
		}
	}
	count := func(q string) (n int) {
		t.Helper()
		if err := f.db.QueryRow(q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return
	}
	event(9, true, "org_a", 200, "ignored") // nothing is on record for somebody never named here
	event(10, false, "org_a", 200, "applied")
	refused("disabled before the first sign-in")
	if n := count(`SELECT count(*) FROM users WHERE sso_subject='cleo-1'`); n != 0 {
		t.Fatalf("a refused sign-in made %d accounts", n)
	}
	if n := count(`SELECT count(*) FROM audit_events WHERE event='auth.sso_refused' AND outcome='denied'`); n != 1 {
		t.Fatalf("%d audit records of the refusal", n)
	}
	event(11, true, "", 200, "ignored")
	refused("an enabling that names no organization")
	event(12, true, "org_a", 200, "applied")
	event(11, false, "org_a", 422, "directory_version_conflict") // a late disabling
	event(13, false, "org_a", 200, "applied")
	refused("disabled again after an enabling")
	event(12, true, "org_a", 422, "directory_version_conflict") // a late enabling
	refused("a late enabling")
	// KyIdentity's Resync sends everybody again as created, with a new version.
	p := directoryPayload("cleo-1", "cleo", 14, true)
	p["org_id"] = "org_a"
	if res := send("resync", "user.created", p); res.Code != 200 || !strings.Contains(res.Body.String(), `"applied"`) {
		t.Fatalf("a resync: %d %s", res.Code, res.Body)
	}
	pastCutoff() // a sign-in begun in the disabling's own second is refused
	if res := signIn(); res.Code != 302 {
		t.Fatalf("enabled again: %d %s", res.Code, res.Body)
	}
}
