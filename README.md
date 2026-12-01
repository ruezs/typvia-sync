# Typvia Sync

Typvia keeps the text you retype every day in one local, encrypted store and
puts it one keystroke away on Windows, macOS, iOS and Android. The
applications are proprietary. This repository holds the parts that the claim
of end-to-end encryption rests on, so that the claim can be checked rather
than taken on trust: the sync server, the encryption library, and the
protocol between them.

## What is here

| Path                                     | What it is                                              | Licence  |
| ---------------------------------------- | ------------------------------------------------------- | -------- |
| [`crates/crypto`](crates/crypto)         | Key derivation, authenticated encryption, key wrapping  | MPL-2.0  |
| [`apps/sync-server`](apps/sync-server)   | The sync server. It stores ciphertext and holds no keys | AGPL-3.0 |
| [`deploy`](deploy)                       | Templates for running the server yourself               | MPL-2.0  |
| [`SECURITY_MODEL.md`](SECURITY_MODEL.md) | Keys, ciphertext format, pairing, what the server sees  | —        |
| [`PROTOCOL.md`](PROTOCOL.md)             | The sync protocol as it is on the wire                  | —        |
| [`SECURITY.md`](SECURITY.md)             | Threat model and how to report a vulnerability          | —        |

## What is not here

The applications, including the client side of sync: the code that decides
what is encrypted before it leaves a device. Its behaviour is specified in
`SECURITY_MODEL.md` and `PROTOCOL.md`, and what it sends can be observed by
running the server from this repository and reading what arrives. The server
has no code path that could decrypt a record, which
`apps/sync-server/internal/redline` checks on every change.

## Run the server

On a deployment host you need neither this source nor a toolchain:

```sh
mkdir -p ~/typvia-sync && cd ~/typvia-sync
curl -fsSL -o docker-compose.yml \
  https://raw.githubusercontent.com/ruezs/typvia-sync/main/deploy/docker/compose.image.yml
echo 'TYPVIA_IMAGE=ghcr.io/leazoot/typvia-sync:latest' > .env
docker compose up -d
curl http://127.0.0.1:8787/healthz
```

[`deploy/docker`](deploy/docker/README.md) covers building from source,
upgrades and backups. [`deploy/cloudflare`](deploy/cloudflare/guide.md) is a
tunnelled deployment that exposes no port, and
[`deploy/cloudflare-webdav`](deploy/cloudflare-webdav/README.md) puts a WebDAV
endpoint for sync on Cloudflare with no server at all.

## Check it yourself

```sh
cargo test --workspace                      # the encryption library
cd apps/sync-server && go test ./...        # the server
```

Requires a stable Rust toolchain with the 2024 edition and Go 1.25 or later.

## Contributing and security

See [`CONTRIBUTING.md`](CONTRIBUTING.md). Do not report a vulnerability in a
public issue: follow [`SECURITY.md`](SECURITY.md).
