# KyNotes Server deployment

Run the container behind an HTTPS reverse proxy on the same Docker network. The
embedded web client is served at `/`; `/api/` is served by the same process.
The compose service joins the external `kypost-net` network (`KYPOST_NETWORK`) at
`KYNOTES_IP` (default `10.89.0.7`); the network must exist, with a subnet holding that
address, before `docker compose up`. It also publishes `5870` on `KYNOTES_BIND` (default
`127.0.0.1`). Set `TRUSTED_PROXY_CIDRS` to the proxy's own address (see
[Trusted proxy addresses](#trusted-proxy-addresses)); in YAML that is `server.behind_proxy`
and `server.trusted_proxies`. The proxy must forward the client address through
`X-Forwarded-For`.

For local/LAN access without a reverse proxy, use the development override. Overlays are
selected once through `COMPOSE_FILE` in `.env` (a source build adds `docker-compose.build.yml`;
an explicit `-f` list would drop it):

```bash
# Existing install? Your .env is kept: the copy below never overwrites one, and the build overlay is
# appended to the COMPOSE_FILE chain you already have (a LAN-DNS override survives). A source install must set it before its first `up -d` on this checkout,
# or a bare `up -d` pulls the published image instead of rebuilding.
# Installs from before the published image existed have no COMPOSE_FILE line yet: run this block once,
# then confirm with `docker compose config --images` (must print kynotes-server:local, not the ghcr.io name).
(umask 077; t=$(mktemp ./.env.XXXXXX) && touch .env \
  && cf=$({ grep '^COMPOSE_FILE=' .env || [ $? -eq 1 ]; } | tail -n1 | cut -d= -f2-) && cf=${cf:-docker-compose.yml} \
  && case ":$cf:" in *:docker-compose.build.yml:*) ;; *) cf="$cf:docker-compose.build.yml";; esac && case ":$cf:" in *:docker-compose.local.yml:*) ;; *) cf="$cf:docker-compose.local.yml";; esac \
  && { grep -v -e '^COMPOSE_FILE=' .env || [ $? -eq 1 ]; } > "$t" \
  && printf 'COMPOSE_FILE=%s\n' "$cf" >> "$t" && mv "$t" .env)
docker compose up -d
```

It publishes `8081` on the host's loopback address and forwards it to the server's
internal port `8080`. For LAN access set `KYNOTES_LOCAL_BIND=0.0.0.0` in `.env`; the
listener is plaintext HTTP. Do not use this override for an internet-facing deployment.

The default compose file uses the named `kynotes_data` volume for `/data`.
Restart without `--volumes` to preserve notes:

```bash
docker compose down
docker compose up -d
```

Do not run `docker compose down --volumes` unless you intentionally want to
delete the KyNotes database and encrypted blobs. Confirm the mount before a
maintenance restart:

```bash
docker inspect "$(docker compose ps -q kynotes-server)" --format '{{range .Mounts}}{{.Destination}} <- {{.Name}}{{"\n"}}{{end}}'
```

The server applies read-header, read, write, idle, and graceful-shutdown
timeouts from the configuration. Keep the default non-root container,
read-only root filesystem, dropped capabilities, and `/data`/`/tmp` writable
mounts.

## Accounts

An account is an administrator account (manages KyNotes, cannot open notes) or an
everyday account (writes notes), never both. The web first-run setup creates one of
each. While no account exists the server keeps a one-time setup token in
`secrets/setup.token` (0600) and logs a `setup_token` notice pointing to that file at every start (without printing the token value); the setup screen asks
for it and setup deletes it, so a stranger who reaches a fresh install first cannot claim it.
Delete the file and restart to mint a new one. On an empty database, `BOOTSTRAP_ADMIN_USER`/`BOOTSTRAP_ADMIN_PASS` create the
administrator account and the optional `BOOTSTRAP_EVERYDAY_USER`/`BOOTSTRAP_EVERYDAY_PASS`
the everyday account (a different username); both must change their password at first
sign-in. If the log shows `no_active_admin`, no administrator account is left: create one
with the CLI below.

Prefer the web account setup: putting a real password in a CLI flag exposes it to shell
history and process listings. The maintenance CLI still supports
`kynotes-server user add --username <name> --password <pass> [--admin | --everyday]`;
use only with that exposure understood, or supply the supported derived-secret JSON on
stdin as described by the CLI usage. Never paste a real command/password into a report.
The command creates an account (everyday unless `--admin`; it changes its password at first sign-in)
and prints its recovery code once:

```
recovery code: xxxx-xxxx-xxxx
```

Store it offline. It is single-use, it unlocks the account without the password,
and the server keeps only an Argon2id hash of it. `POST /api/v1/auth/recover`
consumes it and returns a fresh one in the response.

Authentication verifiers use Argon2id (64 MiB, t=3, p=4). Legacy scrypt verifiers are
refused by the current verifier. This is an upgrade compatibility limit, **not an
instruction to delete or recreate an existing database**. Preserve a complete backup of
the database, encrypted blobs and deployment keys, and retain the old application revision
before attempting an upgrade. Test account access and content recovery on a scratch copy;
if the legacy accounts cannot authenticate, stop and obtain a supported migration/recovery
procedure before switching the live instance. This guide does not establish an automatic
scrypt-to-Argon2id migration.

## Backup settings

| Variable | Default | Meaning |
|---|---|---|
| `KYNOTES_BACKUP_DIR` | empty | Directory for sealed `.kycap` copies. The container is read-only, so mount one (`./backups:/backups`) and point this at it. Empty disables local copies. |
| `KYNOTES_BACKUP_KEEP` | `7` | Newest N local copies kept. Must be at least 1. |
| `KYNOTES_BACKUP_DEPOSIT_INTERVAL` | `24h` | Default schedule. `0` disables; the floor is `15m`. The admin UI setting overrides this. |
| `KYNOTES_BACKUP_ALLOW_PRIVATE_RECOVERY` | `false` | Admit a KyRecovery on a private or carrier-grade NAT address. HTTPS is still required; loopback, link-local and reserved ranges stay refused. |
| `KYNOTES_DNS` | unset | Only with `docker-compose.lan-dns.yml`: the LAN resolver the container uses, for a KyRecovery that resolves only there. Set it in `.env` next to `COMPOSE_FILE` (every later compose command needs it once the overlay is in the chain) and recreate the container. |

The snippet appends `docker-compose.lan-dns.yml` to whatever `COMPOSE_FILE` chain `.env` already
holds (build overlay, local override) and leaves the rest of the chain alone; the resolver
sits next to it: the resolver comes from an exported
`KYNOTES_DNS` (`export KYNOTES_DNS=<addr>`; fish: `set -x KYNOTES_DNS <addr>`) or, when that is unset, from the `KYNOTES_DNS` line
already in `.env`; there is no default, the block refuses to guess. An exported value overrides
`.env`, so re-running is a no-op only while `KYNOTES_DNS` is unset in your shell. One block for every install type:

```bash
(umask 077; touch .env \
  && cf=$({ grep '^COMPOSE_FILE=' .env || [ $? -eq 1 ]; } | tail -n1 | cut -d= -f2-) && cf=${cf:-docker-compose.yml} \
  && dns=${KYNOTES_DNS:-$({ grep '^KYNOTES_DNS=' .env || [ $? -eq 1 ]; } | tail -n1 | cut -d= -f2-)} \
  && : "${dns:?no resolver chosen: export KYNOTES_DNS=<your LAN resolver> (fish: set -x KYNOTES_DNS <addr>), then re-run this block}" \
  && case ":$cf:" in *:docker-compose.lan-dns.yml:*) ;; *) cf="$cf:docker-compose.lan-dns.yml";; esac \
  && t=$(mktemp ./.env.XXXXXX) && { grep -v -e '^COMPOSE_FILE=' -e '^KYNOTES_DNS=' .env || [ $? -eq 1 ]; } > "$t" \
  && printf 'COMPOSE_FILE=%s\nKYNOTES_DNS=%s\n' "$cf" "$dns" >> "$t" && mv "$t" .env)
docker compose up -d --force-recreate
docker inspect KyNotes-Server --format '{{.HostConfig.Dns}}'   # must print the resolver you chose
```

The admin Backups section supports pin-by-hand, pairing, local sealed copies,
manual backup, export, drill, unpair and a persisted schedule (off or 15 minutes–366 days).
The loop polls every minute and counts from the last attempt, including failures.
A key without a destination is a precondition failure. A remote failure reports any
local copy that did succeed; a local failure does not cancel the deposit.

Use [RESTORE.md](RESTORE.md) for sealed recovery and the blob-coverage limitations.
CLI `deposit` and `backup-drill` run inside a running server over the local admin socket
`<data_dir>/admin.sock` (no step-up; access to the socket is container access), and take the
data-directory lock themselves when it is stopped. `export-capsule --out FILE` always needs a
stopped server. Both print the JSON result and exit 1 on failure.
`copy-data-dir --out DIR` and `restore-data-dir --in DIR` are local plaintext copies.

Every destructive backup action, including capsule export, uses POST and requires admin step-up plus CSRF;
confirm the account password in the backup screen. "Back up now" (deposit) needs only an admin session
plus CSRF, as in the other Ky products: it seals to the already-pinned key and cannot redirect or reveal data. HTTP mutations also require CSRF.
Unpair removes URL/token rows only; the KyRecovery admin separately revokes the token.
The suite key, receipts and local copies remain. Pinning a different key is refused.

TLS protects the incoming key, token and receipt. Pin the suite key manually or compare
fingerprints out of band. Preserve existing deployment secrets and token sealer labels.
Shutdown waits for a bounded 16-minute backup operation; Compose allows 17 minutes
before forcibly terminating the process.

## Audit records

Audit records are kept for good by default. `KYNOTES_AUDIT_RETENTION` (or `audit.retention` in the
config file) sets how long they are kept instead, for example `24h`; it must be at least `1h`, and
`0` or empty deletes nothing. With Docker Compose, add the variable to the service's `environment`.
A single server removes older records at each clean-up (`gc.interval`, one hour by default), whether or not
`gc.enabled` is set. The newest backup result stays, because the Backups page shows it. Deleted records
can't be brought back, except from a backup made before; backups keep the records they were made with.

## Plaintext copy

Back up with the server stopped: stop the container, copy `/data` as one unit,
then start it. Restore only while stopped, run `integrity-check` and
`consistency-check`, and start the server after both checks pass.

Migrations run at startup. Make a backup before upgrades.

**Upgrading to the release with migration 0045 (push reminders follow the sign-in): no rolling update.**
Stop every old KyNotes server, the one that runs the reminders included, before the first new one starts.
An old server that keeps running on the migrated database ends a sign-in without ending its browser's
push reminders, and sends reminders without checking whether they have ended, so a browser that has signed
out can still get a push, an empty one, until the last old server is stopped.
After the update, a browser with push reminders on gets none until KyNotes is next opened there while signed in.

**Upgrading a multi-tenant install to the release that tells phones of a deleted organisation: no rolling update.**
Stop every old KyNotes server, the one that runs the reminders included, before the first new one starts.
An old server tells an organisation's phones to erase their copies as soon as the organisation is marked
deleted, also when the final deletion hasn't begun.

To roll back, stop
the server, restore the backup directory, run both integrity checks, and start
again. `copy-data-dir` copies the database without migrating it, so a copy made with the newer
image is still the old schema. Offline `export-capsule`, `deposit`, `backup-drill` and `mirror-blobs`
never migrate either: they refuse a database another release wrote, so back up with the release that
is running. A release refuses to start on a database a newer release
migrated; select the previous image before restoring and checking a pre-upgrade copy. The server holds a data-directory lock (`.kynotes.lock`, a kernel `flock`) while
running, so `copy-data-dir`, `restore-data-dir`, `user add`, `quota set`, `bootstrap-admin`,
`integrity-check` and `consistency-check` refuse to run beside it: stop the service first.
The lock file stays after the server exits; it is the held lock that counts, so a crashed
server never blocks the next start. Do not delete the file by hand. `gc --now` is the
exception: it runs beside the live server, refuses an unparsable or negative `--retention`, and
refuses a database another release's schema wrote (so a newer image never migrates it under the live server).

`copy-data-dir --out DIR` needs an absent or empty `DIR` outside the data directory.
`restore-data-dir --in DIR [--force] [--revoke-credentials]` refuses an unknown argument and an `--in` without `kynotes.sqlite`,
`secrets/pairing.key` and `secrets/serversalt.key`. It copies `--in` into a staging
directory inside the data directory, integrity-checks the staged database, then moves the
current entries into `.restore-previous-<random>` and the staged ones into place by rename,
so a failed copy or check leaves the data untouched. Both commands follow a symlinked `--in` or data
directory, refuse a link inside it instead of dropping it, and skip earlier `.restore-*` and `snapshot-*` leftovers. The data directory itself is never
renamed because it is usually a mount point. Remove `.restore-previous-*` yourself once the
restored server checks out.

By default the restored sessions and paired devices keep working, which is what an upgrade
rollback wants. Add `--revoke-credentials` when the copy is older than a revocation you need to
keep: a stolen phone you unpaired, a session you ended, a share link you revoked. It applies what
a capsule restore does to the staged copy: every session and paired device ends (users sign in and
re-pair, and the Android app keeps its copy when its own sign-in ends this way; a browser with push reminders on registers again at its next visit), share links and sealed share links are revoked, and pending invitations are deleted.

Sealed capsules carry `secrets/vapid.key` (Web Push, created on first start), so a capsule
restore keeps push reminders working once each browser has opened KyNotes again; an older capsule without it still restores. It is optional in a
plaintext restore too: a server without it
mints a new one, and each browser with push reminders on re-subscribes the next time it opens KyNotes.

## Ciphertext blob mirror

Capsules exclude both note-version and attachment ciphertext files. Configure one
separate destination under `backup.blob_target` in YAML (see `kynotes.example.yaml`):

| YAML field | Environment override | Meaning |
|---|---|---|
| `url` | `KYNOTES_BLOB_TARGET` | `file:///mnt/backup/kynotes`, `s3://bucket/prefix`, `sftp://user@host:22/dir`, or `smb://host/share/dir` |
| `access_key` | `KYNOTES_BLOB_TARGET_ACCESS_KEY` | S3 access ID, SFTP username, or SMB `DOMAIN\user` |
| `secret` | `KYNOTES_BLOB_TARGET_SECRET` | S3 secret, SFTP password/PEM private key, or SMB password |
| `host_key` | `KYNOTES_BLOB_TARGET_HOST_KEY` | Verified SFTP SHA256 host fingerprint |
| `s3_endpoint` | `KYNOTES_BLOB_TARGET_S3_ENDPOINT` | Optional HTTPS R2/MinIO endpoint |
| `s3_region` | `KYNOTES_BLOB_TARGET_S3_REGION` | Optional region |

Keep credentials in protected deployment configuration, never URL passwords. Compose
passes these variables through; empty overrides preserve YAML values. Effective mirror
credentials are included only inside the encrypted capsule configuration. Admin status
omits credentials and usernames. Mount a `file://` destination into the container and
make it writable by its user; a directory on the same disk is not off-box protection.

With the server stopped, run `kynotes-server test-blob-target --config PATH`. For SFTP,
an absent pin causes the probe to print the presented fingerprint and fail before
authentication. Compare it with the host's key through a trusted independent channel,
then configure it and repeat. Server startup and uploads require a pin. SFTP paths are
relative to the account root. The probe writes a small object; S3 retains/overwrites
that probe, while the other transports remove it.

SFTP uses the shared transport's maintained algorithm policy: no SHA-1 key exchange or
host/authentication signatures, DSA, CBC/RC4/3DES or truncated 96-bit MACs. RSA host and
private authentication keys require at least 2048 actual bits; Ed25519 and supported
NIST ECDSA keys are accepted. A matching fingerprint does not exempt a short host key.
An RSA authentication key signs with SHA-2. Full HMAC-SHA1 remains in the upstream
supported policy; this keyed MAC is distinct from SHA-1 signatures.

Before upgrading a legacy SFTP destination, keep working administrator access, add a strong
host/authentication key and compare its new fingerprint through an independent channel.
Test the new login before deliberately changing the configured pin or credential. Preserve
the destination, account-relative path and remote blob history. Do not delete local blobs,
replica rows, deployment secrets or capsules to bypass a refusal. A failed transfer remains
pending; previously acknowledged replicas are not automatically re-uploaded or scrubbed.

### SMB compatibility choice

The mirror is disabled until a destination is configured. Setting an `smb://` URL explicitly
selects legacy interoperability with an SMB server using NTLM password authentication.
NTLM uses MD4 password derivation, HMAC-MD5 and negotiated RC4; this is not a modern
cryptographic profile. Prefer pinned SFTP, HTTPS S3 or an independently secured OS-managed
mount accessed through `file://`. Keep SMB disabled where this compatibility is unnecessary.
The optional strong-key profile ([STRONG-CRYPTO.md](STRONG-CRYPTO.md)) refuses SMB and a
plain-HTTP `s3_endpoint` at startup.

SMB supports versions 2/3 and requests signing, but the shared library can accept an
unsigned guest session granted by the server. An impersonating server could observe
the NTLMv2 exchange and discard uploads. Restrict SMB to a trusted network and verify
replicas independently. Ciphertext and digest checks do not authenticate that peer or prove
it retained a replica. Choosing SMB does not weaken notebook encryption; it does accept
these credential/transport risks. An existing SMB object is accepted only after its size
and digest verify. No SMB setting is rewritten during this dependency upgrade.

### Transfer and recovery behavior

Admin **Mirror now** works independently of capsule pairing. **Back up now** and scheduled
runs mirror the exact collected capsule inventory after attempting the capsule destinations.
Capsule and mirror results remain separate: a deposit receipt does not prove blob coverage.
CLI `mirror-blobs --config PATH` and `fetch-blobs --config PATH` require a stopped server
and take the same directory lock. All transfers stream; the capsule member size cap does
not limit blob transfers. Product upload limits stay unchanged.

The single-target replica table records successful transfers only. Endpoint, bucket,
prefix, SFTP host key and account-relative namespace changes cause uploads again;
password rotations alone do not. Acknowledgements avoid rereading remote objects on
every run, so later remote deletion is detected during fetch, not by the pending count.
Remote objects are never garbage-collected by KyNotes. Preserve them for every retained
capsule; removing live local objects does not establish that old capsules no longer need them.

There is no atomic transaction spanning SQLite, local GC and remote storage. A blob that
vanishes after snapshot collection is reported as a failure against that retained inventory.
Investigate missing content before relying on the capsule. Operations share a 16-minute
budget; very large backlogs may need repeated **Mirror now** runs before a backup. Successful
acknowledgements survive retries. A future resumable worker/remote scrub is the upgrade path
for workloads exceeding that budget or requiring continuous remote verification.

OIDC login aliases use the configured login rate per client IP. The bounded pending
login store evicts its oldest entry when full; an evicted login must start again.
Removed `backup` commands fail with migration guidance rather than starting the server.
Use `copy-data-dir` for the old local copy, `restore-data-dir` for its restore, and
`restore --in CAPSULE --to EMPTY_DIR` for sealed recovery. Server mode accepts flags only.

With `server.behind_proxy: true`, IP-keyed rate limits use X-Forwarded-For only when
its immediate socket peer is in `server.trusted_proxies`. The right-most untrusted
address identifies the client; untrusted peers and malformed suffixes fall back to the
socket address. Trusted proxies must append the observed peer address or replace the
header with the observed client, never blindly pass client-supplied headers. Configure
only actual proxy networks, not all Internet addresses. IPv6 identities retain /64 grouping.

## Tenancy mode

A self-hosted install is single-tenant: leave `KYNOTES_TENANCY` unset or set it to `single`.
The value is recorded in the database at first start, and a start in another mode is refused.
`multi` is refused at startup in this release, and so are `KYNOTES_STAFF_ORG_ID`,
`KY_CELLS`, `KYNOTES_REGION`, `KYNOTES_DB_DSN` (a PostgreSQL database) and `KYNOTES_SSO_ISSUER`,
`KYNOTES_SSO_CLIENT_ID`, `KYNOTES_SSO_CLIENT_SECRET` and `KYNOTES_SSO_HMAC_SECRET` (its fixed
identity provider), which belong to it. A self-hosted install configures single sign-on under
**Single sign-on** in the administrator console, as before.

### PostgreSQL connection budget

PostgreSQL replicas use one pool per process, including HTTP requests, health probes, the
scheduler's pinned election connection, and its jobs (including native backups). These
settings also apply to PostgreSQL maintenance commands; they do not tune self-hosted SQLite.

| Environment variable | Default | Accepted values |
| --- | --- | --- |
| `KYNOTES_DB_MAX_OPEN_CONNS` | Visible CPUs + 4 | Integer, at least 5 |
| `KYNOTES_DB_MAX_IDLE_CONNS` | `4` | Integer from 0 to max open; 0 keeps no idle connections |
| `KYNOTES_DB_CONN_MAX_LIFETIME` | `5m` | Nonnegative Go duration such as `10m`; 0 disables expiry by age |
| `KYNOTES_DB_CONN_MAX_IDLE_TIME` | `0` | Nonnegative Go duration such as `30s`; 0 disables expiry by idle time |

Leave all four unset to retain the original pool and request behavior. Empty or invalid
values refuse PostgreSQL startup. Lifetime and idle-time limits recycle returned connections;
they do not interrupt a checked-out connection or revoke the worker's election lock.

Setting any of the four enables admission before API and OIDC requests touch the database.
Three slots are reserved: one for worker election, one for scheduled work, and one shared by
`/healthz` and `/readyz`. The remaining slots (at least two) serve API and OIDC requests. Up to
ten requests per slot, and never fewer than 16 (at most 256), can wait in the application for
up to 1 s, enough for a burst of about 75 cheap reads per replica at 7 slots; a full queue or
expired wait returns HTTP 503 with `Retry-After: 1`. Each
authenticated user is capped strictly below the replica's total slots (`max(1, slots/2)`) on both
body intake and API execution, so one account cannot hold every slot, and can queue up to two
more requests per slot (at least 8, at most 64) behind its own cap. With the minimum of 5
connections, two request slots still absorb a short burst instead of refusing it. Static assets and `/livez` are not queued. This bounds admission wait,
not the execution time of an admitted request.

Body intake is separate from database work and releases its slot as soon as reading finishes. A
verified session or paired device uses its own intake lane, sized to the API slots, with a
five-second idle/no-progress read deadline (extended by five seconds for each 16 KiB received on
control bodies — ~3.2 KiB/s minimum — and each 64 KiB on streamed ciphertext uploads — ~12.8 KiB/s
minimum — to stop slow-loris dribbling while allowing slow steady uploads, never exceeding
`server.read_timeout`, and cleared only after the body reaches EOF so slow handlers are not
cancelled). Public control bodies use a separate lane with at least two slots, one reader per
trusted client IP and a five-second read deadline (or the shorter server limit, cleared after
reading). Admin endpoints require admin authorization before reading a body and check it again
afterward. Incoming ciphertext releases its database slot while the client sends bytes and
reacquires it before locking or writing metadata. Control bodies use `server.max_request_bytes`
(16 MiB if it is zero); from a caller their route lets in, a notebook's keys may have 8 MiB and a sealed share
link just over 16 MiB even if it is lower (a proxy in front needs room for 17 MiB). Such larger bodies are in
memory until their request ends, at most four at once and one per account: about 64 MiB. They never take more
than half of the places for verified bodies. Ciphertext keeps its object and chunk limits. Bodyless requests bypass
intake.

Use PgBouncer **session** mode: KyNotes relies on PostgreSQL session advisory locks and on the time
limits it sets on each connection (a lock 5 s, an idle transaction 30 s, a statement 60 s; a
`lock_timeout`, `idle_in_transaction_session_timeout` or `statement_timeout` parameter in
`KYNOTES_DB_DSN` replaces one). Size the
per-database pool so **replicas × `KYNOTES_DB_MAX_OPEN_CONNS` ≤ PgBouncer pool size**. For example,
two replicas capped at 5 can occupy 10 sessions. Count overlapping replicas during rollouts
and leave room for any maintenance commands or other clients sharing that pool.

## Trusted proxy addresses

The compose file leaves `TRUSTED_PROXY_CIDRS` empty, so KyNotes trusts no proxy (only the
container's own loopback). `X-Forwarded-For` is then ignored, and IP-keyed rate limits count
every request through the proxy as the proxy's address: one shared bucket for all users. Set
`TRUSTED_PROXY_CIDRS` to the reverse proxy's own address (for example `172.20.0.5/32`; a bare
address such as `172.20.0.5` means the same, and an entry that is neither stops startup). An
installer must supply it. Releases up to 0.4.2 defaulted to loopback plus all RFC1918 ranges,
which let any host on those networks choose its rate-limit address.

## Office networks

Staff in one office usually reach KyNotes from one public NAT address, so they share every
per-address sign-in bucket and can be refused together on a busy morning. Single Sign-On has
its own bucket, `ratelimit.sso_start_per_minute` (`KYNOTES_RATELIMIT_SSO_START_PER_MINUTE`,
default 300 a minute per address, IPv6 grouped by /64): the OIDC sign-in start, the sign-in
route lookup and the Android sign-in start. Those only hand the user to the identity provider,
which checks the credentials, so 200 people behind one address can each start SSO within a
minute. What a flood can store is bounded instead: one address may hold at most twice that rate
(600) pending browser sign-ins on a replica and is then refused (429) until they finish or
expire, and at most 20,000 are pending at once (per replica, and across all replicas sharing
PostgreSQL), after which new starts are refused (503 with `Retry-After`); a pending sign-in is
never evicted. The count uses a keyed hash of the address
that rotates every 24 hours and is never stored. Password login, login parameters, account
recovery and step-up keep `ratelimit.login_per_minute`, and so do the steps that bind or
register something: the keyring-binding claim (per account) and the Android exchange, which
registers a device (20 a minute per address and `login_per_minute` per account). List the
office's networks under **Server → Office networks** in the administrator console, or set
`ratelimit.exempt_networks` (`KYNOTES_RATELIMIT_EXEMPT_NETWORKS`, comma-separated); the two
lists are combined and the configured half is shown read-only. The list is empty by default.

Requests from a listed network skip those per-address buckets only, and only while the
office budget lasts: all listed networks together may make 300 requests a minute to each
bucket (login, OIDC sign-in start, sign-in route, recovery). Past that, their requests meet the ordinary
per-address bucket again, so one host inside the office cannot make unlimited attempts. The per-account lockouts
(3 failed sign-ins per account and address for 15 minutes, 3 failed recoveries for 60), every
per-account bucket (step-up, password change, pairing, uploads and the rest) and the
back-channel logout throttle still apply. The match uses the client address resolved through
`server.trusted_proxies` as above, so a forged `X-Forwarded-For` cannot claim a listed network.

Entries are CIDR ranges or single addresses, at most 256. Ranges broader than /16 (IPv4) or
/48 (IPv6), loopback and invalid entries are refused: at startup for the configuration (the
server does not start) and with 400 for the setting. A stored list that no longer parses at
startup is ignored with a warning, leaving the configured list. Changing the setting needs a
password step-up and is audited as `admin.rate_limit_networks`; the screen counts the
requests that skipped the limit since the last change or restart.

List only networks you control. Everyone behind a listed address loses the per-address limit,
so never list guest Wi-Fi, a shared or public network, a VPN provider's exit or the reverse
proxy's own address: with a proxy listed and not trusted, every client would be exempt. A
guesser inside a listed network is still held to 3 wrong passwords per account and address every 15
minutes (concurrent guesses included), and to the shared office budget across accounts, but no
longer to the per-address rate.

`X-Forwarded-Proto` and `X-Forwarded-Host` follow the same rule: KyNotes reads them, last value
first, only from a trusted proxy. They shape the SSO callback and KySignOn pairing URL when none
is configured, and the SSO state cookie's `Secure` flag.


## Offline host maintenance preparation

Hosted startup remains unavailable. These commands operate only on an already initialized,
exact-release PostgreSQL schema for tenancy rehearsals; they do not initialize a hosted install,
recover backup bytes or make it ready to serve. Keep every deployment/recovery key unchanged.
Standalone commands and startup retain their existing behavior.

### Create a dedicated staff administrator

Nobody signs in to a multi-tenant server with a password, so there is no command for it. In
KyIdentity, create a separate account in the staff organization (`KYNOTES_STAFF_ORG_ID`), give it the
`kynotes.admin` role and sign in to KyNotes with it: the first sign-in in a browser creates the
administrator account, bound to that KyIdentity account. A user name that an account here already
has is refused; use another one. The account can't open notes. To take the access away, remove the
role or disable the account in KyIdentity.

Remove `BOOTSTRAP_ADMIN_PASS` from the environment: a multi-tenant server refuses to start with it.
`BOOTSTRAP_EVERYDAY_USER` and `BOOTSTRAP_EVERYDAY_PASS` are refused as before.

### Accept deliberate shared-setting changes

A release build refuses `accept-replica-config`, `qualify-object-store`, `check-files` and multi-mode `user` before they run (`config.MultiOnlyCommand`, owner 28 Nov); only the suite's `kye2e` test build runs them. `pg-backup` and `pg-restore` stay in release builds for single-tenant restores ([RESTORE.md](RESTORE.md)).

1. Stop every replica and keep PostgreSQL running. This acknowledgement is the operator's
   responsibility; the command cannot prove that no replica is serving.
2. Preserve the server-salt key that encrypts the sealed recovery token. Mode, staff org and
   region cannot change. Distribute the intended new settings to every replica.
3. With the same deployment file and all shared replica environment settings, run
   `kynotes-server accept-replica-config --confirm-stopped --config <path>` once. The command
   requires environment pairing/salt/SSO/VAPID keys and object-store metadata, loads the full
   app-owned field map without minting keys, and refuses the single-mode append-only mirror.
   Object credentials are outside the fingerprint; no object request is made here.
4. Check success and the platform `admin.replica_config_accepted` event (changed names only).
   An audit failure leaves the fingerprint unchanged. A replica retaining old settings will
   refuse the next startup comparison. Normal hosted startup is still refused until every
   object-store, native-recovery and end-to-end launch prerequisite is satisfied.

No maintenance command selects the unresolved native PostgreSQL backup transport or changes
its retention/drill readiness. See the [restore runbook](RESTORE.md) for restored-target safety.
