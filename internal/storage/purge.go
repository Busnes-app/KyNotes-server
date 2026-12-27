package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/blobstore"
)

// purgeBatch is the most rows one purge transaction deletes, so no batch holds the writer
// lock long enough to stall other transactions on the org.
var purgeBatch = 500

// A purge step deletes one table's rows of the org, keyed by key, children before parents, so
// no statement cascades a whole history. scope names the org with one or more ?.
type purgeStep struct{ table, key, scope string }

const (
	orgContainers = `(SELECT id FROM containers WHERE org_id=?)`
	orgObjects    = `(SELECT o.id FROM objects o JOIN containers c ON c.id=o.container_id WHERE c.org_id=?)`
	orgUsers      = `(SELECT id FROM users WHERE org_id=?)`
	orgDevices    = `(SELECT d.id FROM devices d JOIN users u ON u.id=d.user_id WHERE u.org_id=?)`
)

// purgeSteps is the purge order. TestPurgeOrderCoversEveryCascade fails when a table with a
// cascading foreign key to a purged table is missing from it.
var purgeSteps = []purgeStep{
	// Containers, bottom-up.
	{"activity", "id", "container_id IN " + orgContainers},
	{"share_links", "id", "object_id IN " + orgObjects},
	{"attachment_refs", "attachment_id,object_id,object_version", "object_id IN " + orgObjects},
	{"mentions", "comment_id,mentioned_user_id", "comment_id IN (SELECT id FROM comments WHERE container_id IN " + orgContainers + ")"},
	{"comments", "id", "container_id IN " + orgContainers},
	{"conflicts", "id", "org_id=?"},
	{"object_versions", "object_id,version", "org_id=?"},
	{"attachments", "id", "org_id=?"},
	{"upload_sessions", "id", "org_id=?"},
	{"objects", "id", "container_id IN " + orgContainers},
	{"invitation_envelopes", "invitation_id,container_id", "container_id IN " + orgContainers},
	{"invitations", "id", "container_id IN " + orgContainers},
	{"key_envelopes", "id", "container_id IN " + orgContainers},
	{"device_containers", "device_id,container_id", "container_id IN " + orgContainers},
	{"blob_containers", "digest,container_id", "org_id=?"},
	{"memberships", "id", "container_id IN " + orgContainers},
	{"containers", "id", "org_id=?"},
	{"blobs", "org_id,digest", "org_id=?"},
	// Users: first the rows with no foreign key, then each user's rows, the users last.
	{"audit_events", "id", "org_id=?"},
	{"sealed_share_links", "id", "org_id=?"},
	{"org_pool", "org_id", "org_id=?"},
	{"pairing_nonces", "nonce", "user_id IN " + orgUsers},
	{"sso_directory_state", "issuer,subject", "(issuer,subject) IN (SELECT sso_issuer,sso_subject FROM users WHERE org_id=? AND sso_subject<>'')"},
	{"sso_login_cutoffs", "issuer,subject", "(issuer,subject) IN (SELECT sso_issuer,sso_subject FROM users WHERE org_id=? AND sso_subject<>'')"},
	{"link_requests", "id", "user_id IN " + orgUsers},
	{"sso_stepup", "id", "session_id IN (SELECT id FROM sessions WHERE user_id IN " + orgUsers + ")"},
	{"sso_keyring_bindings", "session_id", "session_id IN (SELECT id FROM sessions WHERE user_id IN " + orgUsers + ")"},
	{"sso_key_setup", "session_id", "session_id IN (SELECT id FROM sessions WHERE user_id IN " + orgUsers + ")"},
	{"sso_device_keyring_bindings", "device_id", "device_id IN " + orgDevices},
	{"sso_device_key_setup", "device_id", "device_id IN " + orgDevices},
	{"sessions", "id", "user_id IN " + orgUsers},
	{"push_registrations", "device_id", "device_id IN " + orgDevices},
	{"user_identities", "user_id", "user_id IN " + orgUsers},
	{"devices", "id", "user_id IN " + orgUsers}, // its phones still learn it (recordEndedDevices)
	{"reminders", "id", "user_id IN " + orgUsers},
	{"web_push_subscriptions", "id", "user_id IN " + orgUsers},
	{"users", "id", "org_id=?"},
}

// PurgeObjects deletes one org's whole object-storage prefix (spec, Deleted, step 4).
// may is asked before each deletion; its error stops the step for a later run.
type PurgeObjects func(ctx context.Context, org string, may func(context.Context) error) error

// orgPurgeable holds while an org's data may be purged: KyIdentity reported it deleted, on a feed read
// within OrgDeleteFeedMaxAge. orgPurgeDue adds that this is still to be done.
var (
	orgPurgeable = `status='deleted' AND ` + orgFeedReadWithin(OrgDeleteFeedMaxAge)
	orgPurgeDue  = orgPurgeable + ` AND purged_at=''`
)

type queryRower interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// errPurgeStopped ends a purge whose org may no longer be purged. What is gone stays gone and its
// progress is kept, so a run after the next complete read of a still deleted org goes on.
var errPurgeStopped = errors.New("purge: the org is no longer deleted, or the directory was not read lately")

// checkPurgeable is asked in every transaction of a purge and before every object it deletes: the read
// can become too old, and a restored backup can put the org back.
func checkPurgeable(ctx context.Context, q queryRower, org string) error {
	var n int
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM orgs WHERE id=? AND `+orgPurgeable, org).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return errPurgeStopped
	}
	return nil
}

// PurgeDeletedOrgs purges every deleted org not yet purged (orgPurgeDue). It runs on the elected
// worker in multi mode only; single mode has no deleted org and does nothing here.
func PurgeDeletedOrgs(ctx context.Context, db *sql.DB, objects PurgeObjects) error {
	tenancy, err := TenancyOfContext(ctx, db)
	if err != nil || !tenancy.Multi() {
		return err
	}
	if tenancy.StaffOrg == "" {
		return errors.New("purge: staff org is not configured")
	}
	rows, err := db.QueryContext(ctx, `SELECT id FROM orgs WHERE `+orgPurgeDue)
	if err != nil {
		return err
	}
	var orgs []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		orgs = append(orgs, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	var errs []error
	for _, org := range orgs {
		if org == DefaultOrgID || org == tenancy.StaffOrg {
			errs = append(errs, fmt.Errorf("purge: refusing to purge protected org %s", org))
			continue
		}
		if err := PurgeOrg(ctx, db, objects, org); err != nil && !errors.Is(err, errPurgeStopped) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// PurgeOrg deletes every row of one deleted org in short batches behind a fail-closed audit row,
// then marks its tombstone purged (spec, Lifecycle, Deleted). It is idempotent: a purge killed
// between batches finishes on its next run. After the rows, the org's object prefix goes, on
// every run. The tombstone is marked purged only by a run whose prefix delete started at least
// LatePutWindow after the purge fenced the org's writers, so a late PUT cannot outlive it.
func PurgeOrg(ctx context.Context, db *sql.DB, objects PurgeObjects, org string) error {
	ctx = OrgWrite(ctx, org)
	if objects == nil {
		return errors.New("purge: no object store") // multi mode has no blobs anywhere else
	}
	tenancy, err := TenancyOfContext(ctx, db)
	if err != nil {
		return err
	}
	if tenancy.Multi() && tenancy.StaffOrg == "" {
		return errors.New("purge: staff org is not configured")
	}
	if org == DefaultOrgID || (tenancy.StaffOrg != "" && org == tenancy.StaffOrg) {
		return fmt.Errorf("purge: refusing to purge protected org %s", org)
	}
	fenced, err := purgeFence(ctx, db, org)
	if err != nil {
		return err // nothing is deleted without the record that the purge began
	}
	progress := "purge_rows:" + org + ":"
	steps := purgeStepsFor(db)
	for _, step := range steps {
		if _, err := purgeTable(ctx, db, step, org, progress+step.table, checkPurgeable); err != nil {
			return fmt.Errorf("purge %s: %w", step.table, err)
		}
	}
	waited := fenced >= int64(blobstore.LatePutWindow/time.Second)
	may := func(ctx context.Context) error { return checkPurgeable(ctx, db, org) }
	if err := may(ctx); err != nil {
		return err
	}
	if err := objects(ctx, org, may); err != nil {
		return fmt.Errorf("purge objects: %w", err)
	}
	if !waited {
		return nil // a PUT admitted before the fence may still land; a later run deletes it
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := checkPurgeable(ctx, tx, org); err != nil {
		return err
	}
	if IsPostgres(db) {
		if _, err := tx.ExecContext(ctx, `DELETE FROM org_usage WHERE org_id=?`, org); err != nil {
			return err
		}
	}
	// The counts of every run of this purge, kept with each batch, so a resumed purge's audit
	// still describes all of it.
	counts := make([]string, 0, len(steps))
	for _, step := range steps {
		var n string
		err := tx.QueryRowContext(ctx, `SELECT value FROM server_settings WHERE key=?`, progress+step.table).Scan(&n)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		counts = append(counts, step.table+"="+n)
		if _, err = tx.ExecContext(ctx, `DELETE FROM server_settings WHERE key=?`, progress+step.table); err != nil {
			return err
		}
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM server_settings WHERE key=?`, purgeFenceKey+org); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `UPDATE orgs SET purged_at=? WHERE id=? AND status='deleted'`, time.Now().UTC().Format(time.RFC3339), org)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return errors.Join(err, errors.New("purge: org is no longer deleted"))
	}
	if err = RecordAuditOutcomeTx(tx, "", "platform.org_deleted", "", org, "success", strings.Join(counts, ","), "org-purge"); err != nil {
		return err
	}
	return tx.Commit()
}

const purgeFenceKey = "purge_fence:"

// purgeFence returns the seconds, in database time, since the org's purge began. The first run
// records that time with the platform.org_purge_started audit, in one transaction. The org is
// deleted before then, so every writer admitted later is refused.
func purgeFence(ctx context.Context, db *sql.DB, org string) (int64, error) {
	clock := `SELECT CAST(strftime('%s','now') AS INTEGER)`
	if IsPostgres(db) {
		clock = `SELECT floor(extract(epoch FROM clock_timestamp()))::bigint`
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if err := checkPurgeable(ctx, tx, org); err != nil {
		return 0, err
	}
	var now int64
	if err := tx.QueryRowContext(ctx, clock).Scan(&now); err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO server_settings(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO NOTHING`, purgeFenceKey+org, strconv.FormatInt(now, 10), time.Now().UTC().Format(time.RFC3339))
	if err != nil {
		return 0, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return 0, err
	} else if n == 1 {
		if err := RecordAuditOutcomeTx(tx, "", "platform.org_purge_started", "", org, "success", "", "org-purge"); err != nil {
			return 0, err
		}
	}
	var since string
	if err := tx.QueryRowContext(ctx, `SELECT value FROM server_settings WHERE key=?`, purgeFenceKey+org).Scan(&since); err != nil {
		return 0, err
	}
	start, err := strconv.ParseInt(since, 10, 64)
	if err != nil {
		return 0, err
	}
	return now - start, tx.Commit()
}

// purgeTable deletes the step's rows in batches. When progress names a server_settings row, each
// batch adds its count there in its own transaction. check, if any, runs first in each.
func purgeTable(ctx context.Context, db *sql.DB, step purgeStep, org, progress string, check func(context.Context, queryRower, string) error) (int64, error) {
	key := step.key
	if strings.Contains(key, ",") {
		key = "(" + key + ")"
	}
	order := ""
	if step.table == "devices" {
		order = " ORDER BY id" // recordEndedDevices and the delete take the same batch
	}
	batch := key + ` IN (SELECT ` + step.key + ` FROM ` + step.table + ` WHERE ` + step.scope + order + ` LIMIT ` + fmt.Sprint(purgeBatch) + `)`
	q := `DELETE FROM ` + step.table + ` WHERE ` + batch
	args := make([]any, strings.Count(step.scope, "?"))
	for i := range args {
		args[i] = org
	}
	var total int64
	for {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return total, err
		}
		if check != nil {
			err = check(ctx, tx, org)
		}
		if err == nil && step.table == "devices" {
			err = recordEndedDevices(ctx, tx, batch, args)
		}
		var res sql.Result
		if err == nil {
			res, err = tx.ExecContext(ctx, q, args...)
		}
		var n int64
		if err == nil {
			n, _ = res.RowsAffected()
			if progress != "" && n > 0 {
				_, err = tx.ExecContext(ctx, `INSERT INTO server_settings(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=CAST(CAST(server_settings.value AS BIGINT)+? AS TEXT)`, progress, strconv.FormatInt(n, 10), time.Now().UTC().Format(time.RFC3339), n)
			}
		}
		if err == nil {
			err = tx.Commit()
		}
		if err != nil {
			tx.Rollback()
			return total, err
		}
		total += n
		if err := purgeBatchHook(step.table); err != nil {
			return total, err
		}
		if n < int64(purgeBatch) {
			return total, nil
		}
	}
}

// EndedDeviceKeep is how long a phone removed with its account or org is still answered device_revoked. It outlives
// every native sign-in.
const EndedDeviceKeep = 100 * 24 * time.Hour

const day = "2006-01-02"

// recordEndedDevices keeps the secret hashes of the phones a batch is about to delete, native or paired, with
// the day of the deletion: the time until a record goes starts there, however long ago a device was
// revoked, and again when a restored account is erased once more. Until its row goes, a device is judged
// by it: the row, the org's tombstone and the purge's fence say the same before anything is deleted.
func recordEndedDevices(ctx context.Context, tx *sql.Tx, batch string, args []any) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO ended_devices(secret_hash,ended_on) SELECT secret_hash,? FROM devices WHERE platform<>'identity' AND `+batch+` ON CONFLICT(secret_hash) DO UPDATE SET ended_on=excluded.ended_on`, append([]any{time.Now().UTC().Format(day)}, args...)...)
	return err
}

// DeviceEnded reports whether secretHash is a phone's whose row went with its erased account
// or its purged org.
func DeviceEnded(ctx context.Context, db *sql.DB, secretHash string) (bool, error) {
	var n int
	err := db.QueryRowContext(ctx, `SELECT count(*) FROM ended_devices WHERE secret_hash=?`, secretHash).Scan(&n)
	return n > 0, err
}

// purgeBatchHook runs after each committed batch, so a test can kill a purge between batches.
var purgeBatchHook = func(string) error { return nil }

const (
	ownedContainers = `(SELECT id FROM containers WHERE owner_user_id=?)`
	ownedObjects    = `(SELECT o.id FROM objects o JOIN containers c ON c.id=o.container_id WHERE c.owner_user_id=?)`
)

// eraseSteps are steps 4 and 5 of a member's Delete everything, by the member's ID: the
// notebooks it still owns (no other approved member took them over), children first, then its
// rows elsewhere. Its comments in notebooks others keep become tombstones, and its user row is
// scrubbed and kept (owner decision 12, eraseMember), since comments cascade from it.
var eraseSteps = []purgeStep{
	{"activity", "id", "container_id IN " + ownedContainers},
	{"share_links", "id", "object_id IN " + ownedObjects},
	{"attachment_refs", "attachment_id,object_id,object_version", "object_id IN " + ownedObjects},
	{"mentions", "comment_id,mentioned_user_id", "comment_id IN (SELECT id FROM comments WHERE container_id IN " + ownedContainers + ")"},
	{"comments", "id", "container_id IN " + ownedContainers},
	{"conflicts", "id", "container_id IN " + ownedContainers},
	{"object_versions", "object_id,version", "object_id IN " + ownedObjects},
	{"attachments", "id", "container_id IN " + ownedContainers},
	{"upload_sessions", "id", "container_id IN " + ownedContainers},
	{"objects", "id", "container_id IN " + ownedContainers},
	{"invitation_envelopes", "invitation_id,container_id", "container_id IN " + ownedContainers},
	{"invitations", "id", "container_id IN " + ownedContainers},
	{"key_envelopes", "id", "container_id IN " + ownedContainers},
	{"device_containers", "device_id,container_id", "container_id IN " + ownedContainers},
	{"blob_containers", "digest,container_id", "container_id IN " + ownedContainers},
	{"memberships", "id", "container_id IN " + ownedContainers},
	{"containers", "id", "owner_user_id=?"},
	{"mentions", "comment_id,mentioned_user_id", "mentioned_user_id=? OR comment_id IN (SELECT id FROM comments WHERE author_user_id=?)"},
	{"reminders", "id", "user_id=?"},
	{"web_push_subscriptions", "id", "user_id=?"},
	{"sealed_share_links", "id", "owner_user_id=?"},
	{"upload_sessions", "id", "user_id=?"},
	{"pairing_nonces", "nonce", "user_id=?"}, // no foreign key, so not in the user's cascade
	// The directory's fences for the subject; erased_subjects alone now refuses its sign-in.
	{"sso_directory_state", "issuer,subject", "(issuer,subject) IN (SELECT sso_issuer,sso_subject FROM users WHERE id=? AND sso_subject<>'')"},
	{"sso_login_cutoffs", "issuer,subject", "(issuer,subject) IN (SELECT sso_issuer,sso_subject FROM users WHERE id=? AND sso_subject<>'')"},
	{"link_requests", "id", "user_id=?"},
	{"sso_stepup", "id", "session_id IN (SELECT id FROM sessions WHERE user_id=?)"},
	{"sso_keyring_bindings", "session_id", "session_id IN (SELECT id FROM sessions WHERE user_id=?)"},
	{"sso_key_setup", "session_id", "session_id IN (SELECT id FROM sessions WHERE user_id=?)"},
	{"sso_device_keyring_bindings", "device_id", "device_id IN (SELECT id FROM devices WHERE user_id=?)"},
	{"sso_device_key_setup", "device_id", "device_id IN (SELECT id FROM devices WHERE user_id=?)"},
	{"sessions", "id", "user_id=?"},
	{"push_registrations", "device_id", "device_id IN (SELECT id FROM devices WHERE user_id=?)"},
	{"key_envelopes", "id", "device_id IN (SELECT id FROM devices WHERE user_id=?)"},
	{"device_containers", "device_id,container_id", "device_id IN (SELECT id FROM devices WHERE user_id=?)"},
	{"invitation_envelopes", "invitation_id,container_id", "device_id IN (SELECT id FROM devices WHERE user_id=?)"},
	{"user_identities", "user_id", "user_id=?"},
	{"devices", "id", "user_id=?"}, // its phones still learn it (recordEndedDevices)
	{"memberships", "id", "user_id=?"},
}

// EraseMembers finishes every Delete everything begun by a user.erased event (users with status
// erased), in batches, resumably: a worker killed between batches finishes on its next run.
// Multi mode only. Pages the member wrote in notebooks others keep stay: they are the team's.
func EraseMembers(ctx context.Context, db *sql.DB) error {
	tenancy, err := TenancyOfContext(ctx, db)
	if err != nil || !tenancy.Multi() {
		return err
	}
	// A scrubbed account (it has no secret any more) is done; the rest resume.
	rows, err := db.QueryContext(ctx, `SELECT id,org_id FROM users WHERE status='erased' AND auth_secret_hash<>''`)
	if err != nil {
		return err
	}
	type erasedUser struct{ id, org string }
	var users []erasedUser
	for rows.Next() {
		var user erasedUser
		if err := rows.Scan(&user.id, &user.org); err != nil {
			rows.Close()
			return err
		}
		users = append(users, user)
	}
	rows.Close()
	for _, user := range users {
		ctx := OrgWrite(ctx, user.org)
		steps := eraseStepsFor(db)
		for _, step := range steps {
			if _, err := purgeTable(ctx, db, step, user.id, "", nil); err != nil {
				return fmt.Errorf("erase %s: %w", step.table, err)
			}
		}
		if err := eraseMember(ctx, db, user.id); err != nil {
			return err
		}
		if err := RecordAuditOutcomeContext(ctx, db, "", "platform.member_erased", "", "", "success", "", "member-erase"); err != nil {
			return err
		}
	}
	return rows.Err()
}

// RemovedPrefix begins the username of a deleted person's account, before its ID: the directory gives
// the old name to the next person. The bare ID would not do: others can see it, so somebody could be
// given it as a username, and then the deletion could never be applied.
const RemovedPrefix = "removed:"

// ReservedUsername says that no person may have name. Everything that writes a username somebody
// chose must ask it.
func ReservedUsername(name string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(name)), RemovedPrefix)
}

// eraseMember tombstones the member's comments in notebooks others keep, in batches (ciphertext
// cleared, as a comment deletion does), each at a fresh change sequence of its notebook so every
// device syncs the deletion. Then it scrubs the user row down to its random ID: no name, secret,
// salt, recovery or SSO binding is left (owner decision 12). erased_subjects keeps the subject,
// so it can never sign in again. The cleanup backend preserves SQLite's reserved row space
// when tests exercise the same path there; production multi mode uses PostgreSQL.
func eraseMember(ctx context.Context, db *sql.DB, user string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	for {
		n, err := tombstoneBatch(ctx, db, user, now)
		if err != nil {
			return err
		}
		if n < purgeBatch {
			break
		}
	}
	_, err := db.ExecContext(ctx, `UPDATE users SET username='removed:'||id,auth_secret_hash='',login_salt='',recovery_hash='',recovery_used_at='',sso_subject='',sso_issuer='',password_admin_known=0,key_resets='',role='user',updated_at=? WHERE id=? AND status='erased'`, now, user)
	return err
}

// tombstoneBatch tombstones up to purgeBatch of the member's live comments in one transaction.
func tombstoneBatch(ctx context.Context, db *sql.DB, user, now string) (int, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT id,container_id FROM comments WHERE author_user_id=? AND deleted_at='' LIMIT `+fmt.Sprint(purgeBatch), user)
	if err != nil {
		return 0, err
	}
	var batch [][2]string
	for rows.Next() {
		var c [2]string
		if err := rows.Scan(&c[0], &c[1]); err != nil {
			rows.Close()
			return 0, err
		}
		batch = append(batch, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, c := range batch {
		// One sequence per comment: sync pages by change_seq, so rows must not share one.
		seq, err := CleanupFor(db).AdvanceSeq(tx, c[1], now)
		if err != nil {
			return 0, err
		}
		if err := CleanupFor(db).TombstoneComment(tx, c[0], now, seq); err != nil {
			return 0, err
		}
	}
	return len(batch), tx.Commit()
}

func purgeStepsFor(db *sql.DB) []purgeStep {
	if !IsPostgres(db) {
		return purgeSteps
	}
	return append([]purgeStep{
		{"replica_presence", "user_id,container_id", "user_id IN " + orgUsers + " OR container_id IN " + orgContainers},
		{"replica_blob_publishes", "org_id,digest,lease_id", "org_id=?"},
	}, purgeSteps...)
}
func eraseStepsFor(db *sql.DB) []purgeStep {
	if !IsPostgres(db) {
		return eraseSteps
	}
	return append([]purgeStep{{"replica_presence", "user_id,container_id", "user_id=? OR container_id IN " + ownedContainers}}, eraseSteps...)
}
