package httpapi

import (
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/sso"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// One person's first sign-ins at the same moment, in two tabs or on two phones, all get the one account
// the first of them made. A name somebody else took at that moment is refused as a taken name is.
func TestSimultaneousFirstSignIns(t *testing.T) {
	st, err := storage.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	db := st.DB()
	settings := sso.SSOSettings{Enabled: true, IssuerURL: "https://id.example", ClientID: "kynotes", AutoProvision: true}
	type answer struct {
		id   string
		ok   bool
		code int
		body string
	}
	signIn := func(subject, username string, n int, meanwhile string) (got []answer) {
		t.Helper()
		// Writes wait for this transaction, so every sign-in looks for the account before one can make it.
		tx, err := db.BeginTx(storage.OrgWrite(t.Context(), storage.DefaultOrgID), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if meanwhile != "" {
			if _, err := tx.Exec(`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,role,account_kind,status,sso_subject,sso_issuer,created_at,updated_at,org_id) VALUES('usr_else',?,'h','s',1,'user','user','active','somebody-else','https://id.example','t','t',?)`, meanwhile, storage.DefaultOrgID); err != nil {
				t.Fatal(err)
			}
		}
		answers := make(chan answer, n)
		for range n {
			go func() {
				w := httptest.NewRecorder()
				id, _, ok := provisionSSOUser(w, httptest.NewRequest("GET", "/", nil), db, config.Config{}, settings, storage.Tenancy{}, &sso.Claims{Subject: subject, Username: username})
				answers <- answer{id, ok, w.Code, w.Body.String()}
			}()
		}
		time.Sleep(time.Second)
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		for range n {
			got = append(got, <-answers)
		}
		return got
	}
	got := signIn("subject-ada", "Ada", 3, "")
	for _, a := range got {
		if !a.ok || a.id == "" || a.id != got[0].id {
			t.Fatalf("%+v", got)
		}
	}
	var users, made int
	if err := db.QueryRow(`SELECT (SELECT count(*) FROM users WHERE sso_subject='subject-ada'),(SELECT count(*) FROM audit_events WHERE event='user.auto_provision')`).Scan(&users, &made); err != nil || users != 1 || made != 1 {
		t.Fatalf("%d accounts, %d records: %v", users, made, err)
	}
	// The other tab's account may also appear between the look for the account and the look at the name.
	var other answer
	hook := func() {
		onNoAccountFound.Store(nil)
		other = signIn("subject-eve", "Eve", 1, "")[0]
	}
	onNoAccountFound.Store(&hook)
	defer onNoAccountFound.Store(nil)
	if got := signIn("subject-eve", "Eve", 1, "")[0]; !got.ok || !other.ok || got.id != other.id {
		t.Fatalf("%+v, and %+v", got, other)
	}
	if got := signIn("subject-bob", "Bob", 1, "bob")[0]; got.ok || got.code != 403 || !strings.Contains(got.body, "account_link_required") {
		t.Fatalf("%+v", got)
	}
	// Every try meets an account that is gone again when it looks: it ends, and asks for a new sign-in.
	inTheWay := []string{`CREATE TRIGGER in_the_way BEFORE INSERT ON users BEGIN SELECT RAISE(IGNORE); END`}
	if storage.OnPostgresTest() {
		inTheWay = []string{`CREATE FUNCTION in_the_way() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NULL; END'`, `CREATE TRIGGER in_the_way BEFORE INSERT ON users FOR EACH ROW EXECUTE FUNCTION in_the_way()`}
	}
	for _, q := range inTheWay {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if got := signIn("subject-cleo", "Cleo", 1, "")[0]; got.ok || got.id != "" || got.code != 400 || strings.Count(got.body, `"invalid_state"`) != 1 {
		t.Fatalf("%+v", got)
	}
}
