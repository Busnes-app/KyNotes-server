package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

// seedPurgeOrg puts one row of everything a purge must reach into org, IDs prefixed by tag.
func seedPurgeOrg(t *testing.T, s *Store, org, tag string) []string {
	t.Helper()
	id := func(kind string) string { return kind + "_" + tag }
	u, u2, c, o, cm, a, d, ses, inv := id("usr"), id("usr2"), id("cnt"), id("obj"), id("cmt"), id("att"), id("dev"), id("ses"), id("inv")
	digest := strings.Repeat(tag[:1], 64)
	if err := s.WithTx(context.Background(), func(tx *sql.Tx) error {
		for _, q := range []string{
			`INSERT INTO orgs(id,status,home_region) VALUES('` + org + `','active','eu') ON CONFLICT(id) DO NOTHING`,
			`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,created_at,updated_at,org_id,sso_issuer,sso_subject) VALUES('` + u + `','name-` + u + `','x','x',1,'t','t','` + org + `','iss','sub-` + tag + `'),('` + u2 + `','name-` + u2 + `','x','x',1,'t','t','` + org + `','','')`,
			`INSERT INTO containers(id,kind,owner_user_id,created_at,updated_at,org_id) VALUES('` + c + `','team','` + u + `','t','t','` + org + `')`,
			`INSERT INTO memberships(id,container_id,user_id,role,created_at) VALUES('` + id("mem") + `','` + c + `','` + u + `','owner','t'),('` + id("mem2") + `','` + c + `','` + u2 + `','editor','t')`,
			`INSERT INTO objects(id,container_id,kind,current_version,change_seq,created_at,updated_at) VALUES('` + o + `','` + c + `','note',1,1,'t','t')`,
			`INSERT INTO blobs(digest,size_bytes,created_at,org_id) VALUES('` + digest + `',2,'t','` + org + `')`,
			`INSERT INTO blob_containers(digest,container_id,first_seen_at,org_id) VALUES('` + digest + `','` + c + `','t','` + org + `')`,
			`INSERT INTO object_versions(object_id,version,blob_digest,ciphertext_bytes,key_generation,change_seq,created_at,org_id) VALUES('` + o + `',1,'` + digest + `',2,1,1,'t','` + org + `')`,
			`INSERT INTO conflicts(id,object_id,container_id,base_version,current_version,blob_digest,ciphertext_bytes,key_generation,change_seq,created_at,org_id) VALUES('` + id("cfl") + `','` + o + `','` + c + `',0,1,'` + digest + `',2,1,1,'t','` + org + `')`,
			`INSERT INTO comments(id,container_id,object_id,author_user_id,body_ciphertext,key_generation,change_seq,created_at) VALUES('` + cm + `','` + c + `','` + o + `','` + u + `',X'6374',1,1,'t')`,
			`INSERT INTO mentions(comment_id,mentioned_user_id) VALUES('` + cm + `','` + u2 + `')`,
			`INSERT INTO activity(id,container_id,actor_user_id,event,change_seq,created_at) VALUES('` + id("act") + `','` + c + `','` + u + `','e',1,'t')`,
			`INSERT INTO attachments(id,container_id,blob_digest,ciphertext_bytes,metadata_ciphertext,key_generation,change_seq,created_at,org_id) VALUES('` + a + `','` + c + `','` + digest + `',2,X'',1,1,'t','` + org + `')`,
			`INSERT INTO attachment_refs(attachment_id,object_id,object_version,created_at) VALUES('` + a + `','` + o + `',1,'t')`,
			`INSERT INTO share_links(id,token_hash,object_id,object_version,expires_at,created_at) VALUES('` + id("lnk") + `','th-` + tag + `','` + o + `',1,'2099','t')`,
			`INSERT INTO upload_sessions(id,user_id,container_id,declared_bytes,chunk_bytes,created_at,updated_at,expires_at,org_id) VALUES('` + id("ups") + `','` + u + `','` + c + `',2,2,'t','t','t','` + org + `')`,
			`INSERT INTO devices(id,user_id,public_key,fingerprint,secret_hash,platform,created_at) VALUES('` + d + `','` + u + `','k','f-` + tag + `','h','unknown','t'),('` + id("idk") + `','` + u + `','k','g-` + tag + `','h','identity','t')`,
			`INSERT INTO user_identities(user_id,device_id,wrapped_private_key,wrap_alg,created_at,updated_at) VALUES('` + u + `','` + id("idk") + `',X'00','none','t','t')`,
			`INSERT INTO key_envelopes(id,container_id,device_id,key_generation,alg,envelope,created_at) VALUES('` + id("env") + `','` + c + `','` + d + `',1,'a',X'00','t')`,
			`INSERT INTO device_containers(device_id,container_id,selected_at) VALUES('` + d + `','` + c + `','t')`,
			`INSERT INTO push_registrations(device_id,transport,token,updated_at) VALUES('` + d + `','apns','tok','t')`,
			`INSERT INTO invitations(id,container_id,inviter_id,invitee_id,token_hash,role,created_at,expires_at) VALUES('` + inv + `','` + c + `','` + u + `','` + u2 + `','it-` + tag + `','viewer','t','2099')`,
			`INSERT INTO invitation_envelopes(invitation_id,container_id,device_id,key_generation,alg,envelope) VALUES('` + inv + `','` + c + `','` + d + `',1,'a',X'00')`,
			`INSERT INTO sessions(id,user_id,token_hash,csrf_hash,created_at,expires_at,hard_expires_at) VALUES('` + ses + `','` + u + `','sh-` + tag + `','c','t','2099','2099')`,
			`INSERT INTO sso_stepup(id,session_id,action,created_at,expires_at) VALUES('` + id("rea") + `','` + ses + `','user',1,2)`,
			`INSERT INTO sso_keyring_bindings(session_id,binding,delivered,expires_at) VALUES('` + ses + `','{}',0,2)`,
			`INSERT INTO sso_key_setup(session_id,expires_at) VALUES('` + ses + `',2)`,
			`INSERT INTO sso_device_keyring_bindings(device_id,binding,delivered,expires_at) VALUES('` + d + `','{}',0,2)`,
			`INSERT INTO sso_device_key_setup(device_id,expires_at) VALUES('` + d + `',2)`,
			`INSERT INTO sso_native_flows(state,nonce,code_challenge,keyring_pk_hash,redirect_uri,prefix_leaf,prefix_mid,prefix_agg,created_at,expires_at) VALUES('nf-` + tag + `','n','c','h','r','l','m','a',1,2)`,
			`INSERT INTO link_requests(id,user_id,newcomer_session_id,commitment,created_at,expires_at) VALUES('` + id("lrq") + `','` + u + `','` + ses + `',X'00','t','2099')`,
			`INSERT INTO reminders(id,user_id,at,created_at) VALUES('` + id("rmd") + `','` + u + `','2099','t')`,
			`INSERT INTO web_push_subscriptions(id,user_id,endpoint,created_at) VALUES('` + id("wps") + `','` + u + `','https://push.example/` + tag + `','t')`,
			`INSERT INTO sealed_share_links(id,token_hash,ciphertext,expires_at,created_at,owner_user_id,org_id) VALUES('` + id("shl") + `','st-` + tag + `',X'00','2099','t','` + u + `','` + org + `')`,
			`INSERT INTO pairing_nonces(nonce,purpose,user_id,used_at,expires_at) VALUES('n-` + tag + `','p','` + u + `','t','2099')`,
			`INSERT INTO sso_directory_state(issuer,subject,revision,digest,active,event_id) VALUES('iss','sub-` + tag + `',1,'d',1,'e')`,
			`INSERT INTO sso_login_cutoffs(issuer,subject,revoked_before) VALUES('iss','sub-` + tag + `',1)`,
			`INSERT INTO audit_events(id,user_id,event,created_at,at,outcome,org_id) VALUES('` + id("aud") + `','` + u + `','e','t','t','success','` + org + `')`,
			`INSERT INTO org_pool(org_id,seq,expires_at) VALUES('` + org + `',1,'pool-` + tag + `')`,
			`INSERT INTO ended_devices(secret_hash,ended_on) VALUES('ended-` + tag + `','2026-01-01')`,
			`INSERT INTO ended_sessions(token_hash,mark,ended_at) VALUES('ended-` + tag + `','` + SessionMark(ses) + `','2099')`,
		} {
			if _, err := tx.Exec(q); err != nil {
				return fmt.Errorf("%.90s: %w", q, err)
			}
		}
		if s.pg {
			if _, err := tx.Exec(`INSERT INTO replica_presence(user_id,container_id,state,expires_at) VALUES(?,?,?,9999999999)`, u, c, "editing"); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return []string{u, u2, c, o, cm, a, d, ses, inv, digest, "sub-" + tag, "pool-" + tag}
}

// everyValue is every table's values, bar the rows a purge keeps on purpose (the tombstone, the
// erased subjects, platform audit rows and the install's own settings).
func everyValue(t *testing.T, s *Store, skip ...string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, table := range catalogTables(t, s) {
		switch table {
		case "orgs", "erased_subjects", "schema_migrations", "server_settings":
			continue
		}
		if slices.Contains(skip, table) {
			continue
		}
		q := `SELECT * FROM ` + table
		if table == "audit_events" {
			q += ` WHERE org_id IS NOT NULL`
		}
		rows, err := s.db.Query(q)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			vals, refs := make([]any, len(cols)), make([]any, len(cols))
			for i := range vals {
				refs[i] = &vals[i]
			}
			if err := rows.Scan(refs...); err != nil {
				t.Fatal(err)
			}
			for _, v := range vals {
				if b, ok := v.([]byte); ok {
					v = string(b)
				}
				out[fmt.Sprint(v)] = table
			}
		}
		rows.Close()
	}
	return out
}

// feedJustRead stamps a complete org feed read, as a poll does: without one nothing is purged or collected.
func feedJustRead(t *testing.T, db *sql.DB) {
	t.Helper()
	if _, err := db.Exec(`UPDATE server_settings SET value=CAST(unixepoch() AS TEXT) WHERE key=?`, OrgFeedReadKey); err != nil {
		t.Fatal(err)
	}
}

func purgeFixture(t *testing.T) (*Store, []string, map[string]string) {
	t.Helper()
	s := openFresh(t)
	for _, q := range []string{`UPDATE server_settings SET value='multi' WHERE key='tenancy_mode'`, `INSERT INTO server_settings(key,value,updated_at) VALUES('region','eu','t'),('cell:eu','','t'),('staff_org_id','org_staff','t')`} {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	feedJustRead(t, s.db)
	seedPurgeOrg(t, s, "org_a", "aaa")
	bIDs := seedPurgeOrg(t, s, "org_b", "bbb")
	before := everyValue(t, s)
	if _, err := s.db.Exec(`UPDATE orgs SET status='deleted' WHERE id='org_b'`); err != nil {
		t.Fatal(err)
	}
	return s, bIDs, before
}

func assertPurged(t *testing.T, s *Store, bIDs []string, before map[string]string) {
	t.Helper()
	after := everyValue(t, s)
	for _, id := range bIDs {
		if table, ok := after[id]; ok {
			t.Errorf("%s survived the purge in %s", id, table)
		}
	}
	for v, table := range before {
		if strings.Contains(v, "aaa") || strings.Contains(v, "org_a") {
			if _, ok := after[v]; !ok {
				t.Errorf("the purge of org_b removed org_a's %q from %s", v, table)
			}
		}
	}
	var purgedAt string
	var deletedAudit int
	if err := s.db.QueryRow(`SELECT purged_at,(SELECT count(*) FROM audit_events WHERE event='platform.org_deleted' AND object_id='org_b' AND org_id IS NULL) FROM orgs WHERE id='org_b'`).Scan(&purgedAt, &deletedAudit); err != nil || purgedAt == "" || deletedAudit != 1 {
		t.Fatalf("tombstone purged_at=%q, org_deleted audits=%d, %v", purgedAt, deletedAudit, err)
	}
}

// A purge leaves no row of the deleted org, keeps its tombstone, and touches no other org.
func TestPurgeLeavesNoRowOfTheOrg(t *testing.T) {
	s, bIDs, before := purgeFixture(t)
	if err := PurgeDeletedOrgs(context.Background(), s.db, noObjects); err != nil {
		t.Fatal(err)
	}
	var purgedAt string
	var users, started int
	if err := s.db.QueryRow(`SELECT purged_at,(SELECT count(*) FROM users WHERE org_id='org_b'),(SELECT count(*) FROM audit_events WHERE event='platform.org_purge_started' AND object_id='org_b') FROM orgs WHERE id='org_b'`).Scan(&purgedAt, &users, &started); err != nil || purgedAt != "" || users != 0 || started != 1 {
		t.Fatalf("inside the late-PUT window: purged_at=%q users=%d started=%d %v", purgedAt, users, started, err)
	}
	if err := PurgeDeletedOrgs(context.Background(), s.db, noObjects); err != nil {
		t.Fatal(err)
	}
	endPurgeWindow(t, s)
	if err := PurgeDeletedOrgs(context.Background(), s.db, noObjects); err != nil {
		t.Fatal(err)
	}
	assertPurged(t, s, bIDs, before)
	var fences int
	if err := s.db.QueryRow(`SELECT (SELECT count(*) FROM server_settings WHERE key LIKE 'purge_fence:%'),(SELECT count(*) FROM audit_events WHERE event='platform.org_purge_started' AND object_id='org_b')`).Scan(&fences, &started); err != nil || fences != 0 || started != 1 {
		t.Fatalf("fence rows=%d started audits=%d %v", fences, started, err)
	}
}

// endPurgeWindow moves every purge fence back past the late-PUT window.
func endPurgeWindow(t *testing.T, s *Store) {
	t.Helper()
	if _, err := s.db.Exec(`UPDATE server_settings SET value='0' WHERE key LIKE 'purge_fence:%'`); err != nil {
		t.Fatal(err)
	}
}

// A purge killed between batches finishes on its next run.
func TestPurgeKilledBetweenBatchesFinishesNextRun(t *testing.T) {
	s, bIDs, before := purgeFixture(t)
	purgeBatch = 1
	calls := 0
	purgeBatchHook = func(table string) error {
		calls++
		if calls == 12 {
			return errors.New("killed")
		}
		return nil
	}
	t.Cleanup(func() { purgeBatch, purgeBatchHook = 500, func(string) error { return nil } })
	if err := PurgeDeletedOrgs(context.Background(), s.db, noObjects); err == nil {
		t.Fatal("the killed purge reported success")
	}
	var purgedAt string
	if err := s.db.QueryRow(`SELECT purged_at FROM orgs WHERE id='org_b'`).Scan(&purgedAt); err != nil || purgedAt != "" {
		t.Fatalf("a killed purge marked the org purged: %q %v", purgedAt, err)
	}
	purgeBatchHook = func(string) error { return nil }
	endPurgeWindow(t, s)
	if err := PurgeDeletedOrgs(context.Background(), s.db, noObjects); err != nil {
		t.Fatal(err)
	}
	assertPurged(t, s, bIDs, before)
	// The completion audit counts the rows of both runs, and no progress row is left.
	var counts string
	var left int
	if err := s.db.QueryRow(`SELECT reason_code,(SELECT count(*) FROM server_settings WHERE key LIKE 'purge_rows:%') FROM audit_events WHERE event='platform.org_deleted' AND object_id='org_b'`).Scan(&counts, &left); err != nil || left != 0 {
		t.Fatalf("counts %q, %d progress rows left (%v)", counts, left, err)
	}
	for _, want := range []string{"activity=1", "comments=1", "containers=1", "users=2", "audit_events=1"} {
		if !strings.Contains(","+counts+",", ","+want+",") {
			t.Errorf("the completion audit %q lacks %s", counts, want)
		}
	}
}

// Between two batches the org is listed as active again, or the last directory read gets too old: not
// one more row or object goes and the progress stays. Once a complete read still says deleted, the
// next run finishes, and its audit counts the rows of both.
func TestPurgeStopsBetweenBatches(t *testing.T) {
	for _, c := range []struct{ name, stop, resume string }{
		{"the org is active again", `UPDATE orgs SET status='active' WHERE id='org_b'`, `UPDATE orgs SET status='deleted' WHERE id='org_b'`},
		{"the read is too old", `UPDATE server_settings SET value=CAST(unixepoch()-3660 AS TEXT) WHERE key='org_feed_read_at'`, `UPDATE server_settings SET value=CAST(unixepoch() AS TEXT) WHERE key='org_feed_read_at'`},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, bIDs, before := purgeFixture(t)
			exec := func(q string) {
				t.Helper()
				if _, err := s.db.Exec(q); err != nil {
					t.Fatal(err)
				}
			}
			purgeBatch = 1
			batches := 0
			purgeBatchHook = func(string) error {
				if batches++; batches == 12 {
					exec(c.stop)
				}
				return nil
			}
			t.Cleanup(func() { purgeBatch, purgeBatchHook = 500, func(string) error { return nil } })
			objects := 0
			step := func(ctx context.Context, _ string, may func(context.Context) error) error {
				objects++
				return may(ctx)
			}
			if err := PurgeDeletedOrgs(context.Background(), s.db, step); err != nil {
				t.Fatal(err)
			}
			var purgedAt string
			var progress int
			if err := s.db.QueryRow(`SELECT purged_at,(SELECT count(*) FROM server_settings WHERE key LIKE 'purge_rows:org_b:%') FROM orgs WHERE id='org_b'`).Scan(&purgedAt, &progress); err != nil {
				t.Fatal(err)
			}
			if batches != 12 || objects != 0 || purgedAt != "" || progress == 0 {
				t.Fatalf("after the stop: %d batches, %d object steps, purged_at %q, %d progress rows; want 12, 0, none and some", batches, objects, purgedAt, progress)
			}
			exec(c.resume)
			endPurgeWindow(t, s)
			if err := PurgeDeletedOrgs(context.Background(), s.db, step); err != nil || objects != 1 {
				t.Fatalf("the next run: %v, %d object steps", err, objects)
			}
			assertPurged(t, s, bIDs, before)
			var counts string
			if err := s.db.QueryRow(`SELECT reason_code FROM audit_events WHERE event='platform.org_deleted' AND object_id='org_b'`).Scan(&counts); err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{"activity=1", "containers=1", "users=2"} {
				if !strings.Contains(","+counts+",", ","+want+",") {
					t.Errorf("the completion audit %q lacks %s", counts, want)
				}
			}
		})
	}
}

// Every table with a foreign key to a purged table is in the purge order, so a new child table
// cannot be left behind (or block a parent's delete).
func TestPurgeOrderCoversEveryCascade(t *testing.T) {
	s := openFresh(t)
	purged := map[string]bool{}
	for _, step := range purgeStepsFor(s.db) {
		purged[step.table] = true
	}
	q := `SELECT m.name,f."table" FROM sqlite_schema m, pragma_foreign_key_list(m.name) f WHERE m.type='table'`
	if s.pg {
		q = `SELECT tc.table_name,ccu.table_name FROM information_schema.table_constraints tc JOIN information_schema.constraint_column_usage ccu ON ccu.constraint_name=tc.constraint_name AND ccu.table_schema=tc.table_schema WHERE tc.constraint_type='FOREIGN KEY' AND tc.table_schema=current_schema()`
	}
	rows, err := s.db.Query(q)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	checked := 0
	for rows.Next() {
		var child, parent string
		if err := rows.Scan(&child, &parent); err != nil {
			t.Fatal(err)
		}
		checked++
		if purged[parent] && !purged[child] && !offInMulti[child] {
			t.Errorf("%s references %s but is not in the purge order", child, parent)
		}
	}
	if checked < 20 {
		t.Fatalf("read only %d foreign keys", checked)
	}
}

// Each purge step deletes by a key that names one row (the table's primary key or a unique
// index), so a batch of purgeBatch keys deletes at most purgeBatch rows.
func TestPurgeStepKeysAreUnique(t *testing.T) {
	s := openFresh(t)
	unique := func(table, key string) bool {
		want := strings.ReplaceAll(key, ",", " ")
		q := `SELECT group_concat(name,' ') FROM (SELECT name FROM pragma_table_info(?) WHERE pk>0 ORDER BY pk)
UNION ALL SELECT (SELECT group_concat(name,' ') FROM (SELECT name FROM pragma_index_info(il.name) ORDER BY seqno)) FROM pragma_index_list(?) il WHERE il."unique"=1`
		if s.pg {
			q = `SELECT string_agg(a.attname,' ' ORDER BY k.ord) FROM pg_index i JOIN pg_class c ON c.oid=i.indrelid CROSS JOIN LATERAL unnest(i.indkey) WITH ORDINALITY AS k(attnum,ord) JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=k.attnum WHERE c.relname=? AND c.relnamespace=current_schema()::regnamespace AND i.indisunique AND i.indexprs IS NULL AND i.indpred IS NULL AND ?<>'' GROUP BY i.indexrelid`
		}
		rows, err := s.db.Query(q, table, table)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var cols sql.NullString
			if err := rows.Scan(&cols); err != nil {
				t.Fatal(err)
			}
			if cols.String == want {
				return true
			}
		}
		return false
	}
	for _, step := range append(append([]purgeStep{}, purgeStepsFor(s.db)...), eraseStepsFor(s.db)...) {
		if !unique(step.table, step.key) {
			t.Errorf("purge step %s: key (%s) is not a unique key", step.table, step.key)
		}
	}
}

// A member's erasure killed between batches finishes on its next run, and leaves no row of its
// account; another org is untouched.
func TestEraseMembersKilledBetweenBatchesFinishesNextRun(t *testing.T) {
	s, _, _ := purgeFixture(t)
	before := everyValue(t, s, "audit_events")
	if _, err := s.db.Exec(`UPDATE orgs SET status='active' WHERE id='org_b'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE users SET status='erased' WHERE id='usr_bbb'`); err != nil {
		t.Fatal(err)
	}
	purgeBatch = 1
	calls := 0
	purgeBatchHook = func(string) error {
		if calls++; calls == 6 {
			return errors.New("killed")
		}
		return nil
	}
	t.Cleanup(func() { purgeBatch, purgeBatchHook = 500, func(string) error { return nil } })
	if err := EraseMembers(context.Background(), s.db); err == nil {
		t.Fatal("the killed erasure reported success")
	}
	purgeBatchHook = func(string) error { return nil }
	if err := EraseMembers(context.Background(), s.db); err != nil {
		t.Fatal(err)
	}
	// Audit rows keep the random ID, which names nobody once the account is deleted (as
	// object_versions.author_user_id does; spec, A member erases).
	after := everyValue(t, s, "audit_events")
	for _, gone := range []string{"cnt_bbb", "obj_bbb", "cmt_bbb", "sub-bbb", "dev_bbb", "ses_bbb"} {
		if table, ok := after[gone]; ok {
			t.Errorf("%s survived the erasure in %s", gone, table)
		}
	}
	// The account row stays, scrubbed to its random ID (owner decision 12).
	var username, subject string
	if err := s.db.QueryRow(`SELECT username,sso_subject FROM users WHERE id='usr_bbb'`).Scan(&username, &subject); err != nil || username != RemovedPrefix+"usr_bbb" || subject != "" {
		t.Fatalf("the erased account: %q %q (%v)", username, subject, err)
	}
	for v := range before {
		if strings.Contains(v, "aaa") {
			if _, ok := after[v]; !ok {
				t.Errorf("erasing org_b's member removed org_a's %q", v)
			}
		}
	}
}

// Erasing a member, or purging a whole org, keeps for each phone its secret's hash and the day of the deletion,
// and nothing else: no device, person or org.
func TestDeletedPhonesLeaveOnlyAHashAndADay(t *testing.T) {
	for name, run := range map[string]func(*Store) error{
		"org":    func(s *Store) error { return PurgeDeletedOrgs(context.Background(), s.db, noObjects) },
		"member": func(s *Store) error { return EraseMembers(context.Background(), s.db) },
	} {
		t.Run(name, func(t *testing.T) {
			s, _, _ := purgeFixture(t)
			if name == "member" {
				if _, err := s.db.Exec(`UPDATE orgs SET status='active' WHERE id='org_b'`); err != nil {
					t.Fatal(err)
				}
				if _, err := s.db.Exec(`UPDATE users SET status='erased' WHERE id='usr_bbb'`); err != nil {
					t.Fatal(err)
				}
			}
			for _, q := range []string{
				`DELETE FROM ended_devices`,
				`DELETE FROM devices WHERE platform<>'identity'`,
				`UPDATE devices SET secret_hash='no phone'`,
				// Erased once before the backup this server was restored from: its time starts again.
				`INSERT INTO ended_devices(secret_hash,ended_on) VALUES('sha256:live','2026-01-01')`,
				// IDs against the insertion order, so that the record and the delete must agree on a batch.
				`INSERT INTO devices(id,user_id,public_key,fingerprint,secret_hash,platform,created_at,sso_issuer,revoked_at) VALUES
('zz_live','usr_bbb','k','f1','sha256:live','android','t','iss',''),
('aa_revoked','usr_bbb','k','f2','sha256:revoked','ios','t','iss','2020-01-31T23:59:59Z'),
('mm_live','usr_bbb','k','f3','sha256:live-2','android','t','iss',''),
('mm_linked','usr_bbb','k','f4','sha256:linked','web','t','',''),
('nn_other','usr_aaa','k','f5','sha256:other','android','t','iss','')`,
			} {
				if _, err := s.db.Exec(q); err != nil {
					t.Fatal(err)
				}
			}
			purgeBatch = 1
			t.Cleanup(func() { purgeBatch, purgeBatchHook = 500, func(string) error { return nil } })
			var gone, kept int
			purgeBatchHook = func(table string) error { // after each batch: what is gone is recorded, and no more
				if table != "devices" {
					return nil
				}
				err := s.db.QueryRow(`SELECT (SELECT count(*) FROM ended_devices WHERE ended_on>'2026-01-01'),4-(SELECT count(*) FROM devices WHERE id IN ('zz_live','aa_revoked','mm_live','mm_linked'))`).Scan(&kept, &gone)
				if err == nil && kept != gone {
					t.Errorf("%d devices gone, %d recorded", gone, kept)
				}
				return err
			}
			today := time.Now().UTC().Format("2006-01-02")
			if err := run(s); err != nil {
				t.Fatal(err)
			}
			rows, err := s.db.Query(`SELECT * FROM ended_devices`)
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			if cols, _ := rows.Columns(); !slices.Equal(cols, []string{"secret_hash", "ended_on"}) {
				t.Fatalf("columns %v", cols)
			}
			got := map[string]string{}
			for rows.Next() {
				var hash, on string
				if err := rows.Scan(&hash, &on); err != nil {
					t.Fatal(err)
				}
				got[hash] = on
			}
			want := map[string]string{"sha256:live": today, "sha256:live-2": today, "sha256:revoked": today, "sha256:linked": today}
			if !maps.Equal(got, want) {
				t.Errorf("recorded %v, want %v", got, want)
			}
		})
	}
}

// A sign-in that was being stored when the purge began is waited for: its phone is removed and recorded like
// the others.
func TestAPurgeRecordsAPhoneSignedInMeanwhile(t *testing.T) {
	s, _, _ := purgeFixture(t)
	tx, err := s.db.BeginTx(OrgWrite(context.Background(), "org_b"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO devices(id,user_id,public_key,fingerprint,secret_hash,platform,created_at,sso_issuer) VALUES('late','usr_bbb','k','late','sha256:late','android','t','iss')`); err != nil {
		t.Fatal(err)
	}
	purged := make(chan error, 1)
	go func() { purged <- PurgeDeletedOrgs(context.Background(), s.db, noObjects) }()
	select {
	case err := <-purged:
		t.Fatalf("the purge did not wait for the sign-in: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-purged; err != nil {
		t.Fatal(err)
	}
	var left, recorded int
	if err := s.db.QueryRow(`SELECT (SELECT count(*) FROM devices WHERE id='late'),(SELECT count(*) FROM ended_devices WHERE secret_hash='sha256:late')`).Scan(&left, &recorded); err != nil || left != 0 || recorded != 1 {
		t.Fatalf("%d rows left, %d recorded, want 0 and 1 (%v)", left, recorded, err)
	}
}

// noObjects is a purge's object step for row-only tests; internal/blobstore tests the real one.
func noObjects(context.Context, string, func(context.Context) error) error { return nil }

func TestPurgeRefusesWithoutObjectsAndKeepsTheOrgUnpurged(t *testing.T) {
	s, _, _ := purgeFixture(t)
	if err := PurgeDeletedOrgs(context.Background(), s.db, nil); err == nil {
		t.Fatal("a purge without an object store succeeded")
	}
	var users int
	if err := s.db.QueryRow(`SELECT count(*) FROM users WHERE org_id='org_b'`).Scan(&users); err != nil || users != 2 {
		t.Fatalf("a purge without an object store deleted rows: users=%d %v", users, err)
	}
	failing := func(context.Context, string, func(context.Context) error) error { return errors.New("bucket down") }
	if err := PurgeDeletedOrgs(context.Background(), s.db, failing); err == nil {
		t.Fatal("a failed prefix delete reported success")
	}
	var purgedAt string
	if err := s.db.QueryRow(`SELECT purged_at FROM orgs WHERE id='org_b'`).Scan(&purgedAt); err != nil || purgedAt != "" {
		t.Fatalf("org marked purged with its objects left: %q %v", purgedAt, err)
	}
}

// An org no longer deleted when the batches end keeps its objects, and one that changes during
// the prefix delete is not marked purged: both decisions re-read the status.
func TestPurgeRereadsTheStatusBeforeThePrefixAndTheMark(t *testing.T) {
	s, _, _ := purgeFixture(t)
	endPurgeWindow(t, s)
	restore := func() {
		if _, err := s.db.Exec(`UPDATE orgs SET status='active' WHERE id='org_b'`); err != nil {
			t.Error(err)
		}
	}
	purgeBatchHook = func(table string) error {
		if table == "users" {
			restore()
		}
		return nil
	}
	t.Cleanup(func() { purgeBatchHook = func(string) error { return nil } })
	called := false
	objects := func(context.Context, string, func(context.Context) error) error { called = true; return nil }
	if err := PurgeOrg(context.Background(), s.db, objects, "org_b"); err == nil || called {
		t.Fatalf("prefix deleted for an org no longer deleted: err=%v called=%v", err, called)
	}
	purgeBatchHook = func(string) error { return nil }
	if _, err := s.db.Exec(`UPDATE orgs SET status='deleted' WHERE id='org_b'`); err != nil {
		t.Fatal(err)
	}
	endPurgeWindow(t, s)
	flip := func(context.Context, string, func(context.Context) error) error { restore(); return nil }
	if err := PurgeOrg(context.Background(), s.db, flip, "org_b"); err == nil {
		t.Fatal("an org restored during the prefix delete was marked purged")
	}
	var purgedAt string
	if err := s.db.QueryRow(`SELECT purged_at FROM orgs WHERE id='org_b'`).Scan(&purgedAt); err != nil || purgedAt != "" {
		t.Fatalf("purged_at=%q %v", purgedAt, err)
	}
	// The same when the directory read gets too old during the prefix delete.
	if _, err := s.db.Exec(`UPDATE orgs SET status='deleted' WHERE id='org_b'`); err != nil {
		t.Fatal(err)
	}
	endPurgeWindow(t, s)
	age := func(context.Context, string, func(context.Context) error) error {
		_, err := s.db.Exec(`UPDATE server_settings SET value=CAST(unixepoch()-3660 AS TEXT) WHERE key=?`, OrgFeedReadKey)
		return err
	}
	if err := PurgeOrg(context.Background(), s.db, age, "org_b"); !errors.Is(err, errPurgeStopped) {
		t.Fatalf("marked purged on a read too old: %v", err)
	}
	var progress int
	if err := s.db.QueryRow(`SELECT purged_at,(SELECT count(*) FROM server_settings WHERE key LIKE 'purge_rows:org_b:%') FROM orgs WHERE id='org_b'`).Scan(&purgedAt, &progress); err != nil || purgedAt != "" || progress == 0 {
		t.Fatalf("purged_at=%q, %d progress rows, %v", purgedAt, progress, err)
	}
}

// PurgeOrg and PurgeDeletedOrgs refuse the staff org (and fail closed if staff_org_id is
// missing in multi mode) without blocking customer org purges.
func TestPurgeRefusesStaffOrgAndMissingStaffConfig(t *testing.T) {
	s, bIDs, before := purgeFixture(t)
	seedPurgeOrg(t, s, "org_staff", "stf")
	if _, err := s.db.Exec(`UPDATE orgs SET status='deleted' WHERE id='org_staff'`); err != nil {
		t.Fatal(err)
	}
	var objectsPurged []string
	objects := func(_ context.Context, org string, _ func(context.Context) error) error {
		objectsPurged = append(objectsPurged, org)
		return nil
	}

	if err := PurgeOrg(context.Background(), s.db, objects, "org_staff"); err == nil {
		t.Fatal("PurgeOrg succeeded for staff org")
	}
	if len(objectsPurged) != 0 {
		t.Fatalf("PurgeOrg touched objects for staff org: %v", objectsPurged)
	}

	if err := PurgeDeletedOrgs(context.Background(), s.db, objects); err == nil {
		t.Fatal("PurgeDeletedOrgs did not report refusal for deleted staff org")
	}
	endPurgeWindow(t, s)
	if err := PurgeDeletedOrgs(context.Background(), s.db, objects); err == nil {
		t.Fatal("second PurgeDeletedOrgs did not report refusal for deleted staff org")
	}
	if slices.Contains(objectsPurged, "org_staff") {
		t.Fatalf("PurgeDeletedOrgs purged staff org objects: %v", objectsPurged)
	}
	if !slices.Contains(objectsPurged, "org_b") {
		t.Fatalf("PurgeDeletedOrgs failed to purge customer org_b: %v", objectsPurged)
	}
	var staffUsers, staffFences int
	var staffPurgedAt string
	if err := s.db.QueryRow(`SELECT (SELECT count(*) FROM users WHERE org_id='org_staff'),(SELECT count(*) FROM server_settings WHERE key='purge_fence:org_staff'),purged_at FROM orgs WHERE id='org_staff'`).Scan(&staffUsers, &staffFences, &staffPurgedAt); err != nil || staffUsers != 2 || staffFences != 0 || staffPurgedAt != "" {
		t.Fatalf("staff org damaged: users=%d fences=%d purged_at=%q err=%v", staffUsers, staffFences, staffPurgedAt, err)
	}
	assertPurged(t, s, bIDs, before)

	// Fail closed in multi mode if staff_org_id is missing.
	if _, err := s.db.Exec(`DELETE FROM server_settings WHERE key='staff_org_id'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE orgs SET status='deleted' WHERE id='org_a'`); err != nil {
		t.Fatal(err)
	}
	objectsPurged = nil
	if err := PurgeOrg(context.Background(), s.db, objects, "org_a"); err == nil {
		t.Fatal("PurgeOrg succeeded with missing staff_org_id in multi mode")
	}
	if err := PurgeDeletedOrgs(context.Background(), s.db, objects); err == nil {
		t.Fatal("PurgeDeletedOrgs succeeded with missing staff_org_id in multi mode")
	}
	if len(objectsPurged) != 0 {
		t.Fatalf("objects purged with missing staff_org_id: %v", objectsPurged)
	}
}
