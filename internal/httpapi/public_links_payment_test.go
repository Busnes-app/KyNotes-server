package httpapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// On the hosted service public links work from seven days after an org's first payment, for making one and for
// opening one, each org by its own. Until then its members are told why, and list and take back what they have.
func TestPublicLinksWaitForTheFirstPayment(t *testing.T) {
	p := newPairClient(t, strings.Repeat("p", 32))
	a, b := p.addUserInOrg(t, "a-writer", "org_a"), p.addUserInOrg(t, "b-writer", "org_b")
	body := []byte(`{"ciphertext":"` + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)) + `","expiresAt":"` + time.Now().UTC().Add(time.Hour).Format(time.RFC3339) + `"}`)
	share := func(m member) (int, string) {
		t.Helper()
		return status(t, m.do(t, http.MethodPost, "/api/v1/share-links", body, true, false))
	}
	made := func(m member) (link struct{ ID, Token string }) {
		t.Helper()
		if code, answer := share(m); code != http.StatusOK || json.Unmarshal([]byte(answer), &link) != nil {
			t.Fatalf("make a link: %d %s", code, answer)
		}
		return link
	}
	openLink := func(token string) (int, string, http.Header) { // as a stranger
		t.Helper()
		res, err := http.Get(p.url + "/api/v1/share-links/" + token)
		if err != nil {
			t.Fatal(err)
		}
		code, answer := status(t, res)
		return code, answer, res.Header
	}
	told := func(m member) (out struct {
		Allowed bool
		Message string
	}) {
		t.Helper()
		if code, answer := status(t, m.do(t, http.MethodGet, "/api/v1/share-links/status", nil, false, false)); code != http.StatusOK || json.Unmarshal([]byte(answer), &out) != nil {
			t.Fatalf("status: %d %s", code, answer)
		}
		return out
	}
	set := func(q string, args ...any) {
		t.Helper()
		if _, err := p.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}

	// Self-hosted: nobody pays, and links work.
	if s := told(b); !s.Allowed || s.Message != "" {
		t.Fatalf("single mode: %+v", s)
	}
	linkA, linkB, extraB := made(a), made(b), made(b)
	if code, answer, _ := openLink(linkB.Token); code != http.StatusOK {
		t.Fatalf("single mode: %d %s", code, answer)
	}

	toMultiMode(t, p.db, "org_staff")
	set(`UPDATE orgs SET first_payment_at=0`)
	grant(t, p, "org_a", 1<<30, time.Now().Add(time.Hour))
	grant(t, p, "org_b", 1<<30, time.Now().Add(time.Hour))
	paidAt := time.Now().Add(-storage.PublicLinksAfter - time.Minute).Unix()
	set(`UPDATE orgs SET first_payment_at=? WHERE id='org_a'`, paidAt)

	refused := func(when, words string) {
		t.Helper()
		if code, answer := share(b); code != http.StatusForbidden || errorCode(t, answer) != "public_links_off" || !strings.Contains(answer, words) {
			t.Fatalf("%s: make a link: %d %s", when, code, answer)
		}
		if s := told(b); s.Allowed || !strings.Contains(s.Message, words) {
			t.Fatalf("%s: status: %+v", when, s)
		}
		code, answer, header := openLink(linkB.Token)
		if code != http.StatusForbidden || errorCode(t, answer) != "public_links_off" || header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: open a link: %d %s", when, code, answer)
		}
		if strings.Contains(answer, "pay") {
			t.Fatalf("%s: a stranger is told about payments: %s", when, answer)
		}
		// The org beside it is not touched.
		if s := told(a); !s.Allowed {
			t.Fatalf("%s: org_a: %+v", when, s)
		}
		if code, answer, _ := openLink(linkA.Token); code != http.StatusOK {
			t.Fatalf("%s: org_a's link: %d %s", when, code, answer)
		}
		made(a)
	}
	refused("no payment", "No payment is recorded yet.")
	recent := time.Now().Add(-storage.PublicLinksAfter + time.Hour)
	set(`UPDATE orgs SET first_payment_at=? WHERE id='org_b'`, recent.Unix())
	refused("in the waiting time", "on "+recent.Add(storage.PublicLinksAfter).UTC().Format("2 January 2006 at 15:04")+" UTC.")

	var rows int
	if err := p.db.QueryRow(`SELECT COUNT(*) FROM sealed_share_links WHERE org_id='org_b'`).Scan(&rows); err != nil || rows != 2 {
		t.Fatalf("a refusal left %d links (%v)", rows, err)
	}
	if code, answer := status(t, b.do(t, http.MethodGet, "/api/v1/share-links", nil, false, false)); code != http.StatusOK || !strings.Contains(answer, linkB.ID) {
		t.Fatalf("list while off: %d %s", code, answer)
	}
	if code, answer := status(t, b.do(t, http.MethodDelete, "/api/v1/share-links/"+extraB.ID, nil, true, false)); code >= 300 {
		t.Fatalf("take back while off: %d %s", code, answer)
	}

	// The waiting time is over: the kept link opens, the one taken back does not.
	set(`UPDATE orgs SET first_payment_at=? WHERE id='org_b'`, paidAt)
	if code, answer, _ := openLink(linkB.Token); code != http.StatusOK {
		t.Fatalf("after the waiting time: %d %s", code, answer)
	}
	if code, _, _ := openLink(extraB.Token); code != http.StatusNotFound {
		t.Fatalf("taken back: %d", code)
	}
	made(b)

	// A paid org that is paused follows the pause rules, not this one.
	set(`UPDATE orgs SET status='suspended' WHERE id='org_b'`)
	if code, answer, _ := openLink(linkB.Token); code != http.StatusNotFound {
		t.Fatalf("paused: %d %s", code, answer)
	}
	if code, answer := share(b); code != http.StatusForbidden || errorCode(t, answer) != "org_not_active" {
		t.Fatalf("paused: make a link: %d %s", code, answer)
	}
}
