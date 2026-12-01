# Typvia sync server · Docker

English · [简体中文](README.zh-CN.md)

Two files, two ways to run it:

- **`compose.image.yml`** — for the deployment host. Runs a published image; the
  host needs **no source, no Go and no build toolchain**.
- **`docker-compose.yml`** — for a development machine. Builds the image from
  this repository's source, then runs it.

For remote access with no port exposed at all, see
[`../cloudflare/`](../cloudflare/guide.md) (Cloudflare Tunnel).

## Deployment host: pull and run

Images are pushed to GHCR by `.github/workflows/publish-sync-server.yml` as
`ghcr.io/<owner>/typvia-sync`, tagged `latest` (default branch), `sha-xxxxxxx`
(every commit) and `1.2.3` / `1.2` (when a `v1.2.3` tag is pushed). Substitute
your own owner if you are running a fork.

```sh
mkdir -p ~/typvia-sync && cd ~/typvia-sync
curl -fsSL -o docker-compose.yml \
  https://raw.githubusercontent.com/ruezs/typvia-sync/main/deploy/docker/compose.image.yml
echo 'TYPVIA_IMAGE=ghcr.io/leazoot/typvia-sync:latest' > .env
docker compose up -d
curl http://127.0.0.1:8787/healthz    # {"status":"ok"}
```

In production, replace `latest` with a concrete version (`:1.2.3`) or commit
(`:sha-xxxxxxx`) — rolling back is then one line and `up -d`.

**GHCR packages are private by default.** After the first push, go to GitHub →
Packages → the package → Package settings → Change visibility → Public so the
host can pull anonymously. To keep it private, log in on the host first:

```sh
echo <PAT with read:packages> | docker login ghcr.io -u <owner> --password-stdin
```

Images are multi-arch (linux/amd64 + linux/arm64), so an x86 VPS and an arm NAS
both pull the same tag.

## Development machine: build from source

Run this from the **repository root** — the image needs `apps/sync-server/`, so
the build context is the repository root:

```sh
docker compose -f deploy/docker/docker-compose.yml up -d --build
```

## Connecting a client

Settings → Sync → Set up sync → Self-hosted server, then enter the server
address. There is no account to create on the server: the first device creates
the account and registers itself, and every device after that joins with a
pairing code.

## Just the binary, no container

```sh
cd apps/sync-server && go run ./cmd/typvia-sync-server
```

It listens on `127.0.0.1:8787` and writes `typvia-sync.db` into the working
directory. Two environment variables are the entire configuration —
`TYPVIA_SYNC_LISTEN` and `TYPVIA_SYNC_DB` (the `-listen` / `-db` flags take
precedence). Cross-compiling a static binary to drop on a server is one line,
because the SQLite driver is pure Go and the result has no dependencies:

```sh
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build ./cmd/typvia-sync-server
```

## Making it reachable from another device

Both compose files bind the port to `127.0.0.1`, deliberately. Clients validate
the server address strictly — **https, or http on loopback** — and never disable
certificate verification. So reaching the server from another device means one
of two things:

- put Caddy or nginx in front to terminate TLS and reverse-proxy to
  `127.0.0.1:8787`, leaving the port mapping on loopback; or
- switch to [`../cloudflare/`](../cloudflare/guide.md), which opens no port at
  all. Replace `build:` with `image: ${TYPVIA_IMAGE}` in that compose file and it
  needs no source either.

Binding straight to `0.0.0.0` only gets you a plaintext listener that clients
refuse to talk to.

## Operating it

- **Backups** — see "Daily backup" below. The server itself keeps a whole
  copy of its database in `snapshots/` in the `sync-data` volume once a day,
  the newest 14 (`TYPVIA_SYNC_SNAPSHOT_KEEP` changes that). Those copies sit on
  the same machine and go when it goes, so send them somewhere else as well.
- **Upgrades** — `docker compose pull && docker compose up -d` (for the
  build-from-source file, `up -d --build`). Migrations run at startup inside a
  transaction and roll back as a whole on failure.
- **What it keeps** — the newest version of every item, deletions included.
  A version that a newer one replaced is removed seven days after the newer
  one arrived. The database file reuses the freed space rather than shrinking;
  `sqlite3 <file> VACUUM` with the service stopped gives it back to the disk.
- **What the server can see** — ciphertext and metadata only. It holds no keys
  and contains no decryption path.

## Daily backup

The `backup` service in `compose.image.yml` uploads each new daily copy to an
object storage bucket every hour, **encrypted on this host with your backup
password first** — the bucket only ever holds ciphertext — and keeps 30 days
there. Cloudflare R2 is shown below; its free allowance is plenty.

1. Cloudflare dashboard → R2 → create a bucket, e.g. `typvia-backup`.
2. R2 → Manage API tokens → create a token with "Object Read & Write" on that
   bucket only. Note the access key id, the secret access key and the S3
   endpoint shown (`https://<account-id>.r2.cloudflarestorage.com`).
3. Add five lines to `.env`:

   ```dotenv
   TYPVIA_BACKUP_R2_ENDPOINT=https://<account-id>.r2.cloudflarestorage.com
   TYPVIA_BACKUP_R2_ACCESS_KEY_ID=<access key id>
   TYPVIA_BACKUP_R2_SECRET_ACCESS_KEY=<secret access key>
   TYPVIA_BACKUP_R2_BUCKET=typvia-backup
   TYPVIA_BACKUP_PASSWORD=<a long random password>
   ```

   **Keep a copy of the backup password off this machine** (a password
   manager, say). Without it the backups cannot be opened.

4. `docker compose up -d`.

**Checking it works**: `docker compose logs backup` shows `Copied (new)`; the
bucket gains a `typvia-sync/typvia-sync-<date>.db.bin` each day.
`docker compose run --rm backup list` lists what the bucket holds.

**Restoring** one day's copy (the current database is renamed and kept, not
deleted):

```sh
docker compose stop typvia-sync
docker compose run --rm backup restore 20261201
docker compose start typvia-sync
```

Without those five lines the `backup` service does nothing, and the daily
copies on this host are kept as usual.

## Limiting devices (running a paid service)

Off by default: a server you run for yourself never limits anything, and none
of this needs setting. A hosted service can give each account a number of free
devices and ask for a subscription past that. With `compose.image.yml`, put
these in the same `.env` as `TYPVIA_IMAGE`; with the binary, set them in its
environment.

| Setting                                               | Meaning                                                                                                                                                       |
| ----------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `TYPVIA_SYNC_FREE_DEVICES` (`-free-devices`)          | Devices per account before a subscription is needed. `0`, the default, means no limit.                                                                        |
| `TYPVIA_SYNC_TRIAL_DAYS` (`-trial-days`)              | Days an account may use one device over the free number, once, starting when that device joins. Default `14`; `0` for no trial.                               |
| `TYPVIA_SYNC_POLAR_ORG`                               | Polar organization id. Setting it lets people enter a licence key sold through Polar.                                                                         |
| `TYPVIA_SYNC_POLAR_BENEFIT`                           | Optional: accept only keys of this Polar benefit.                                                                                                             |
| `TYPVIA_SYNC_POLAR_URL`                               | Optional: `https://sandbox-api.polar.sh` while testing.                                                                                                       |
| `TYPVIA_SYNC_APPSTORE_BUNDLE`                         | iOS bundle id. Setting it accepts App Store subscriptions.                                                                                                    |
| `TYPVIA_SYNC_APPSTORE_PRODUCTS`                       | Comma-separated subscription product ids that count.                                                                                                          |
| `TYPVIA_SYNC_APPSTORE_ISSUER`, `_KEY_ID`, `_KEY_FILE` | Optional App Store Server API key (`.p8` path). With it the server asks Apple about renewals itself; without it, renewals arrive when the app is next opened. |
| `TYPVIA_SYNC_PLAY_PACKAGE`                            | Android package name. Setting it accepts Google Play subscriptions.                                                                                           |
| `TYPVIA_SYNC_PLAY_PRODUCTS`                           | Comma-separated subscription product ids that count.                                                                                                          |
| `TYPVIA_SYNC_PLAY_KEY_FILE`                           | Path to a Google service account key file with access to the Play Developer API.                                                                              |
| `TYPVIA_SYNC_STORE_SANDBOX`                           | `1` accepts sandbox and tester purchases, which are free. Test servers only.                                                                                  |

An account over its allowance can still read and remove devices; only sending
stops. Key files are read from the paths given and are never part of the image:
mount them. What the server stores about a purchase is the account, the kind of
purchase, the code or store token it has to show the seller again, and until
when it is good — no name, e-mail or payment details.
