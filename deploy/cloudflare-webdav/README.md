# Typvia sync · WebDAV on Cloudflare

English · [简体中文](README.zh-CN.md)

A place for Typvia to sync through, with no server to keep running: one
Cloudflare Worker in front of one R2 bucket. Your devices seal every record
before it leaves them, so what lands here is ciphertext; the Worker holds no
key and Cloudflare cannot read your snippets.

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/ruezs/typvia-sync/tree/main/deploy/cloudflare-webdav)

## What you need

- A Cloudflare account with R2 turned on. R2 has a free allowance that a
  snippet library sits far inside, but Cloudflare asks for a payment method
  before it enables R2.

## Deploy

**With the button** — press it, sign in, and when asked for `WEBDAV_PASSWORD`
give it a long random one (at least 12 characters; the Worker refuses every
request until it has one). `WEBDAV_USERNAME` may stay `typvia`.

**From a terminal**

```sh
cd deploy/cloudflare-webdav
npm install
npx wrangler login
npx wrangler r2 bucket create typvia-webdav
npx wrangler secret put WEBDAV_PASSWORD     # paste a long random password
npx wrangler deploy
```

Either way you end up with an address like
`https://typvia-webdav.<your-subdomain>.workers.dev`.

## Connect Typvia

Settings → Sync → WebDAV. Enter the address, the username (`typvia` unless you
changed it) and the password. The first device creates the account; every
other device joins it with a pairing code, using the same address and
password.

## What it is, and is not

It answers the five requests Typvia's sync makes — read, write, write only if
absent, write only if unchanged, delete — and nothing else. It cannot list or
move files, so it is not a WebDAV drive for a file manager.

- **Password** — it guards who may store bytes in your bucket. It is not what
  protects your snippets; their keys never leave your devices. Still, use a
  long random one: the address is public.
- **Logs** — request logging is switched off in `wrangler.jsonc`.
- **Limits** — one file is at most 8 MB.
- **Removing it** — delete the Worker and the bucket. Devices keep their own
  full copy of the library.

## Develop

```sh
cp .dev.vars.example .dev.vars   # then set a local password
npx wrangler dev
```

The handler's tests run with the repository's test suite (`pnpm test:js`).
To check a running endpoint with Typvia's own sync client, point the sync
tests at it — the endpoint must accept the requests without credentials, so
put a local proxy that adds them in front:

```sh
TYPVIA_WEBDAV_ENDPOINT=http://127.0.0.1:8798 \
  cargo test -p typvia-sync --test webdav_e2e -- \
  two_devices_converge concurrent_edits real_pairing recovery_re_roots
```
