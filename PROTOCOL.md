# Sync Protocol

This document describes what Typvia devices and a sync server say to each
other: the HTTP endpoints, the JSON shapes, the bytes that are signed, and what
the server stores and for how long. It is meant to be read against the server
in `apps/sync-server/` and the encryption library in `crates/crypto/`. Keys,
the ciphertext format and the threat model are covered in
[SECURITY_MODEL.md](SECURITY_MODEL.md) and only summarised here.

## Scope and trust model

An account is a set of paired devices plus one storage endpoint. Devices never
talk to each other directly; every change passes through the storage.

The server is untrusted storage. It holds ciphertext and routing metadata, has
no keys, and contains no decryption code: a test in
`apps/sync-server/internal/redline/` fails the build if a decryption-capable
package is imported outside the purchase-verification package described under
[Device allowance](#device-allowance-optional). It verifies Ed25519 signatures
on what it receives, but only as an admission filter. Verification on the
receiving device is the one that counts.

A hostile server can refuse service, withhold records, and observe the metadata
listed under [What the server observes](#what-the-server-observes). It cannot
read content, forge a change, move a ciphertext to another record or version,
or add a device that other devices will accept.

## Conventions

- Bodies are JSON. Byte fields are standard base64 with padding.
- Timestamps are integer milliseconds since the Unix epoch, UTC.
- Identifiers are non-blank strings of at most 128 bytes without NUL bytes;
  device names may be 200 bytes.
- In signed byte strings `||` is concatenation, integers are 8 bytes
  little-endian, and a variable-length field is followed by `0x00` where shown.
- Errors share one envelope and never echo request content:
  `{"error": {"code": "...", "message": "..."}}`.

| Code                     | HTTP | Meaning                                    |
| ------------------------ | ---- | ------------------------------------------ |
| `MALFORMED`              | 400  | Invalid input, or a signature check failed |
| `AUTH_CHALLENGE_EXPIRED` | 401  | No valid challenge; request a new one      |
| `SESSION_EXPIRED`        | 401  | Token missing, unknown or expired          |
| `SUBSCRIPTION_REQUIRED`  | 402  | Account is over its device allowance       |
| `DEVICE_REVOKED`         | 403  | The device has been revoked                |
| `NOT_FOUND`              | 404  | Unknown route, resource or pairing         |
| `VERSION_CONFLICT`       | 409  | A pushed version is not head + 1           |
| `DEVICE_REGISTERED`      | 409  | The device id is already registered        |
| `ENTITLEMENT_IN_USE`     | 409  | Purchase is bound to another account       |
| `PAYLOAD_TOO_LARGE`      | 413  | A size limit was exceeded                  |
| `ENTITLEMENT_INVALID`    | 422  | Purchase could not be confirmed as valid   |
| `PROTOCOL_UNSUPPORTED`   | 426  | Protocol version outside server's range    |
| `RATE_LIMITED`           | 429  | A rate limit rejected the request          |
| `INTERNAL`               | 500  | Server failure; details stay in its logs   |
| `ISSUER_UNAVAILABLE`     | 503  | Purchase issuer could not be reached       |

## Version negotiation

The protocol version is an integer, currently `1`, sent as
`X-Typvia-Protocol: 1` on every request. `GET /v1/handshake` (no
authentication) returns the server's range:

```json
{ "protocol_min": 1, "protocol_max": 1, "server_version": "0.1.0" }
```

A header that is present but not an integer inside the range is answered with
`PROTOCOL_UNSUPPORTED` on every `/v1` endpoint. An absent header is accepted,
so the handshake can be used for discovery. A client whose version is outside
the advertised range reports an error; it does not retry with a lower version.

## Accounts and devices

There are no usernames, passwords or e-mail addresses. An account is created by
its first device, which submits a self-signed **root statement**:

```text
POST /v1/accounts
{ "root": { "device_id", "ed25519_pub", "x25519_pub", "name", "platform",
            "created_at", "signature" } }
-> { "account_id": "00000000-0000-4000-8000-000000000000" }

signature = Ed25519 over
  "typvia.root.v1" || device_id || 0x00 || ed25519_pub(32) || x25519_pub(32)
  || name || 0x00 || platform || 0x00 || created_at(8)
```

The server checks the self-signature, assigns a random UUID as the account id
and stores the statement. A device id can be registered once per server; a
second attempt is `DEVICE_REGISTERED`.

Every later device is admitted by an existing one, which signs a
**certificate** for it over:

```text
"typvia.devcert.v1" || device_id || 0x00 || ed25519_pub(32) || x25519_pub(32)
  || name || 0x00 || platform || 0x00 || created_at(8)
  || issued_at(8) || issuer_device_id || 0x00
```

As JSON a certificate has those fields plus `signature`. A device's chain is
its issuer's chain plus its own certificate, root first; the root device's
chain is empty. `GET /v1/devices` (session required) returns the directory:

```text
{ "root_statement": { ...as submitted... },
  "devices": [ { "id", "name", "platform", "ed25519_pub", "x25519_pub",
                 "cert_chain": [ certificate, ... ],
                 "created_at", "revoked_at" } ],
  "revocations": [ { "device_id", "revoked_at", "created_at",
                     "statement": { "issuer_device_id", "revoked_device_id",
                                    "revoked_at", "signature" } } ] }
```

Clients pin the root's public-key fingerprint when they join and accept a
device only if its chain verifies to that root, with no certificate issued at
or after its issuer's revocation time. The directory is input to that check,
not an authority.

## Authentication and replay protection

```text
POST /v1/auth/challenge { "device_id" }
  -> { "challenge": <32 random bytes>, "expires_in": 60 }
POST /v1/auth/session   { "device_id", "sig" }
  -> { "session_token": "...", "expires_in": 900 }

sig = Ed25519 over "typvia.auth.v1" || challenge(32) || device_id
```

One challenge is outstanding per device, valid for 60 seconds, and consumed by
the first session attempt whether or not it succeeds. The token is sent as
`Authorization: Bearer <token>`, lasts 15 minutes and is held in server memory
only, so a restart forces a new exchange. Revocation is checked again on every
request. The token admits a device to the transport and carries no trust
between devices.

Replay of records is prevented on the receiving device, not by the server:

- The record signature and the AEAD associated data both include the version,
  so an old ciphertext cannot be relabelled as a newer version.
- Each device keeps the highest version it has applied per item and drops
  anything at or below it, tombstones included.
- Within a pull, `server_seq` must be strictly increasing and greater than the
  cursor that was sent; otherwise the device aborts the round.

## Record model

A record is the complete encrypted state of one item at one version. There are
no field-level diffs on the wire.

```text
{ "id":          client-generated; the idempotency key for a push
  "entity_type": snippet | template_field | folder | tag | snippet_tag
                 | app_rule | ai_action
  "entity_id":   id of the item
  "version":     integer >= 1, increases by exactly 1 per change to the item
  "ciphertext":  envelope bytes; empty or null on a tombstone
  "deleted_at":  null, or the deletion time on a tombstone
  "updated_at":  time on the producing device's clock
  "device_id":   producing device
  "key_id":      key generation used (0 on a tombstone); a hint, not signed
  "signature":   64-byte Ed25519 signature }
```

Pulled records also carry `server_seq`, a per-account counter the server
assigns on acceptance.

`ciphertext` is the envelope implemented in `crates/crypto/src/envelope.rs`,
`version(1) || key_id(4 LE) || nonce(24) || AEAD`, using XChaCha20-Poly1305
under the account's sync key. The plaintext is a JSON document
`{"payload_version": 1, "entity": {...}}`. The body of a sensitive snippet is
already a vault-key envelope inside that document, so a device without the
vault key cannot open it.

```text
associated data =
  "typvia.sync.v1" || entity_type || 0x00 || entity_id || 0x00 || version(8)

signed bytes =
  "typvia.syncrec.v1" || device_id || 0x00 || entity_type || 0x00
  || entity_id || 0x00 || version(8)
  || deleted_at(8; 0xFFFFFFFFFFFFFFFF when not a tombstone)
  || updated_at(8) || SHA-256(envelope bytes; empty input on a tombstone)
```

A **tombstone** is a record with `deleted_at` set and no ciphertext. It takes
the next version like any other change. A receiving device verifies the
producer's certificate chain and the signature, decrypts, then checks the
version; a record that fails a step is skipped without stopping the batch. A
record whose key generation or payload version the device does not yet
understand is kept pending and retried, not dropped.

## Push

```text
POST /v1/records            (session required)
{ "records": [ record, ... ] }
-> { "results": [ { "id", "server_seq", "duplicate" }, ... ] }
```

The server checks each record: known `entity_type`; positive `version` and
`updated_at`; `device_id` equal to the authenticated device; ciphertext absent
on a tombstone and present otherwise; size limits; and the signature, against
the device's registered public key. `key_id` is stored unchecked.

A batch is atomic. A record whose `id` is already stored is reported with its
existing `server_seq` and `"duplicate": true`. Every other record must have
`version` equal to the item's highest stored version plus one, counting earlier
records in the same batch. If any does not, nothing is stored and the answer is
`VERSION_CONFLICT`, whose error object lists the current head of each
conflicting item as `"conflicts": [{"entity_type", "entity_id",
"head_version"}]` (`head_version` is 0 for an item the server has never seen).

## Pull

```text
GET /v1/records?since=<server_seq>&limit=<n>     (session required)
-> { "records": [ record + "server_seq", ... ], "has_more": true|false }
```

Returns the account's records with `server_seq > since`, ascending, from all
devices including the caller's own. `limit` defaults to 500 and cannot exceed
it; `since=0` is a full pull. Because replaced versions are removed (see
[Retention](#retention)), `server_seq` values increase but are not contiguous.

`GET /v1/changes?since=<server_seq>` (session required) is a server-sent event
stream that tells a device when to pull. Its only event is
`event: change` with `data: {"seq":<server_seq>}`: sent at once if the account
head is already past `since`, then after each push by another device. A device
is not notified of its own pushes, and a slow reader sees only the latest head.
A comment line is sent every 25 seconds and the stream ends when the session
expires. An account may hold 32 open streams; more get `RATE_LIMITED`.

## Conflict handling

The server detects conflicts but cannot resolve them, since it cannot read
either side. On `VERSION_CONFLICT` the device pulls, merges and pushes the
result as `head + 1`. The merge is three-way, over the last state both sides
agreed on, the local state and the remote state:

- A field changed on one side only takes that side's value.
- A non-body field changed on both sides takes the value with the later
  `updated_at`, ties going to the greater device id. Clock skew can pick the
  wrong value here.
- A snippet body changed on both sides is never resolved by clock: the remote
  body is kept and the local one is saved as a conflict copy, which syncs as a
  new item.
- Usage counters take the maximum.
- When one side deleted and the other edited, the tombstone wins.

## Device pairing

Pairing involves a new device **N** and a device already in the account, **T**.
The server relays public material and one sealed blob.

**Rendezvous.** T generates a 12-symbol code (alphabet
`0123456789ABCDEFGHJKMNPQRSTVWXYZ`, 60 random bits) and shows it to the user.
The code never reaches the server; only a lookup derived from it does.

```text
lookup = base32( SHA-256("typvia.pair.lookup.v1" || code)[0..16] )   26 chars
tag    = HKDF-SHA-256(salt = "typvia.pair.hello.v1", ikm = code, info = hello)

POST   /v1/pair/invites                 session  {lookup} -> {expires_in}
POST   /v1/pair/invites/{lookup}/join   none     -> {account_id, session_id,
                                                     expires_in}
POST   /v1/pair/invites/{lookup}/hello  none     {hello, tag} -> {}
GET    /v1/pair/invites/{lookup}        session  -> {status: "pending"}
                                                | {status: "ready", hello, tag}
DELETE /v1/pair/invites/{lookup}        session  -> {}
```

N joins with the code, receives the account id and a relay session, and posts
its `hello` (its device id, name, platform, both public keys and the session
id) with a tag only a holder of the code can compute. T fetches the hello and
checks the tag, so the server cannot substitute N's keys without the code. An
invite lasts 10 minutes, accepts one hello, and can be read only by its own
account. Absent, expired, used and foreign invites all answer `NOT_FOUND`.
`POST /v1/pair/begin {account_id}` opens a relay session directly, for a client
that already knows the account id.

**Offer and claim.**

```text
POST /v1/pair/{session}/offer        (T's session required)
{ "certificate", "sealed_bundle", "bundle_signature" }
-> { "status": "offered" }

POST /v1/pair/{session}/claim        (no authentication, no body)
-> { "status": "pending" }
 | { "status": "ready", "payload": base64(JSON) }
   payload = { "root_statement", "cert_chain",
               "sealed_bundle", "bundle_signature" }
```

On an offer the server checks that the certificate names the authenticated
device as issuer and that its signature verifies, then stores the offer and
registers N with its chain in one transaction. The claim hands the payload out
once. A relay session lasts 10 minutes; an expired, used or unknown one answers
`NOT_FOUND`.

`sealed_bundle` is `ephemeral_x25519_pub(32) || nonce(24) || AEAD`, encrypted
to N's X25519 key and signed by T over `"typvia.pairsig.v1" ||
SHA-256(sealed_bundle) || session_id`. It carries the account's keys and is
opaque to the server.

Both devices then display a short authentication string derived from N's
public keys, T's public key, the root fingerprint and the session id (the
derivation is in [SECURITY_MODEL.md](SECURITY_MODEL.md)). The user compares
them, and N installs nothing before that. This comparison, not the server, is
what establishes that N's keys were not replaced in transit.

## Revocation and key rotation

```text
POST /v1/devices/{id}/revoke         (session required)
{ "revoked_at", "signature" }  ->  { "status": "revoked" }

signature = Ed25519 over
  "typvia.revoke.v1" || revoked_device_id || revoked_at(8)
```

Any non-revoked device can revoke a device of its own account. The server
verifies the signature against the caller's key, stores the statement, marks
the device revoked and drops its sessions. A revoked device is refused at the
challenge step and on every authenticated request (`DEVICE_REVOKED`).

Receiving devices refuse any record from a revoked device whose `updated_at`
is at or after its revocation time, and any certificate it issued at or after
that time; earlier records stay valid. Current clients take the revocation time
from the directory as served and do not re-verify the stored statement.

After a revocation the revoking device creates a new sync key generation
(`key_id + 1`) and sends it to every remaining verified device. Existing
records are not re-encrypted: the revoked device has already seen them, so
rotation isolates only what is written afterwards.

**Key update messages** carry new generations, and vault keys granted after
pairing, between devices:

```text
POST /v1/keys/updates   { "target_device_id", "payload" }  ->  { "seq" }
GET  /v1/keys/updates?since=<seq>
  -> { "updates": [ { "seq", "payload", "created_at" }, ... ] }

payload = JSON { "format": "typvia.keyupd.v1", "sender_device_id",
                 "sealed", "signature" }
```

Both need a session. The target must be a non-revoked device of the same
account, and a device can list only messages addressed to itself. `since` is
also an acknowledgement: the server first deletes the caller's messages with
`seq <= since`, then returns the rest. `sealed` has the layout of a pairing
bundle, encrypted to the target's X25519 key with the target device id bound
into the key derivation and associated data; `signature` covers
`"typvia.keyupdsig.v1" || SHA-256(sealed) || target_device_id`.

**Recovery and root replacement.** A device can store a recovery blob (the
keys, encrypted under a key derived from the recovery code) together with a
`rootproof` public key derived from the master key:

```text
PUT  /v1/recovery   { "blob", "rootproof_pub" }     (session required)
GET  /v1/recovery?account_id=...                    (anonymous) -> { "blob" }
POST /v1/root       { "account_id" }  -> { "challenge", "expires_in": 60 }
POST /v1/root       { "account_id", "proof_sig", "new_root" }
                                      -> { "status": "re-rooted" }

proof_sig = Ed25519 over "typvia.rootproof.v1" || challenge(32) || account_id
```

`proof_sig` is verified against the stored `rootproof_pub`, and `new_root` is a
root statement as in account creation. In one transaction the server replaces
the root statement, marks every existing device revoked and registers the new
root device; all sessions of the account are dropped. The challenge is
single-use and is consumed even if verification fails. The recovering device
then rotates the sync key.

## Retention

- The highest version of every item is kept indefinitely, tombstones included:
  a device that has been offline for any length of time still learns that an
  item was deleted.
- A version that has been replaced is deleted 7 days after the version that
  replaced it was accepted. That time comes from the server's clock; the
  client-supplied `updated_at` plays no part. Removal runs hourly.
- Key update messages are deleted when acknowledged. Expired pairing invites
  are removed when a new one is opened.

The 7-day window exists because a retried push is recognised by record `id`.
If a device retries a version that has since been replaced and removed, the
server answers `VERSION_CONFLICT` and the device merges as usual. Nothing is
lost; at worst an extra conflict copy appears.

## Limits

| Limit                                        | Value                         |
| -------------------------------------------- | ----------------------------- |
| Envelope per record                          | 256 KiB                       |
| Records per push / sum of their envelopes    | 500 / 4 MiB                   |
| Push request body / any other request body   | 8 MiB / 1 MiB                 |
| Records per pull page                        | 500                           |
| Pairing bundle, key update, recovery blob    | 256 KiB each                  |
| Invite hello / tag                           | 4 KiB / exactly 32 bytes      |
| Challenges, per address and device           | burst 10, then 12 per minute  |
| Invite joins, per address                    | burst 10, then 12 per minute  |
| Push, pull and change stream, per device     | burst 120, then 10 per second |
| Recovery blob fetch, per address and account | 1 s wait, doubling to 5 min   |
| Purchase binding, per account and address    | burst 6, then 1 per 10 min    |

Exceeding a size limit is `PAYLOAD_TOO_LARGE` and exceeding a rate is
`RATE_LIMITED`; nothing is truncated. Limits keyed by address use the direct
peer address, so clients behind one reverse proxy share a bucket.

## What the server observes

- **Per account:** a random id, creation time and the root statement.
- **Per device:** id, name, platform, both public keys, certificate chain,
  registration time, revocation time and which device revoked it.
- **Per record:** id, item type, item id, version, envelope size, whether and
  when it is a deletion, the producer's `updated_at`, producing device, key
  generation, signature, arrival order, and when it was replaced. From this the
  server can count items by type and see how often, and from which device, each
  one changes. It cannot see titles, bodies, tags, folder names, or which
  snippets are sensitive.
- **Pairing:** the invite lookup and the hello, which is not encrypted and
  names the new device, its platform and its public keys.
- **Key updates:** sender, target, size and time. The content is sealed.
- **Recovery:** the blob's plaintext header (KDF parameters and salt) and the
  `rootproof` public key.
- **Transport:** client addresses and request timing.

## WebDAV storage

The same records can be kept on a WebDAV endpoint instead of a sync server.
Record bytes, signatures, trust rules and merge rules are identical; only
transport and ordering differ. The client uses `GET`, `PUT` (with `If-Match`
and `If-None-Match: *`), `DELETE` and `MKCOL`, and no directory listing. Before
first use it creates the same file twice with `If-None-Match: *` and refuses
the endpoint unless the second attempt fails. Only `https://` is accepted,
apart from loopback.

```text
<base>/typvia-sync/
  account.json      { "format": "typvia.webdav.v1", "account_id", "created_at" }
  directory.json    { "format": "typvia.webdav.dir.v1", "root_statement",
                      "devices": [...],
                      "revocations": [ { "device_id", "revoked_at" } ] }
  devices/<device_id>/records/<seq>.json    one record per file
  devices/<device_id>/head.json             { "next_seq" }
  keyupdates/<target>/<sender>/<seq>.json   key update payload
  keyupdates/<target>/<sender>/head.json    { "next_seq" }
  pairing/<claim>/answer.json               the claim payload shown above
  pairing/invite-<lookup>/hello.json        { "hello", "tag" }
  recovery/blob.json                        recovery blob
  recovery/rootproof.json                   rootproof public key, 32 raw bytes
```

`<seq>` is a 10-digit zero-padded decimal starting at 1. `<claim>` is the first
16 base32 characters of `SHA-256("typvia.pair.claim.v1" || session_id)`. In
`directory.json` the root statement, keys and certificate chains are base64.

- Each device writes only its own record stream, creating files exclusively
  and then updating its `head.json`. Readers keep one cursor per source device
  in place of `server_seq`.
- `account.json`, record files, pairing files and key updates are created with
  `If-None-Match: *`. `directory.json` is updated by read, merge and
  `If-Match`; a root replacement overwrites it.
- There is no push-time conflict check. A device pulls before it pushes and
  merges when it finds a concurrent version. If two devices publish the same
  version of an item before seeing each other, the record with the greater
  `(updated_at, device_id)` wins on every device and the other body is kept as
  a conflict copy.
- The receiver deletes key update files once consumed. A withdrawn invite is
  closed by writing `{"closed":true}` in place of the hello.
- There are no sessions or challenges; access control is the endpoint's own
  credentials. Nothing checks the master-key proof on root replacement, so that
  step rests on possession of the recovery code alone.

## Device allowance (optional)

A server can limit how many devices an account may have without a purchase.
This is off by default (`TYPVIA_SYNC_FREE_DEVICES` unset or `0`): the endpoints
below answer `NOT_FOUND` and nothing in this section applies. With a free
device count `N` set:

- A pairing offer that would take the account past its limit fails with
  `SUBSCRIPTION_REQUIRED`. The first time an account reaches `N + 1` devices it
  is granted a one-time trial (`TYPVIA_SYNC_TRIAL_DAYS`, default 14) that
  raises its limit to `N + 1`. A valid purchase removes the limit.
- A push from an account holding more non-revoked devices than its limit gets
  `SUBSCRIPTION_REQUIRED`. Pulling, authenticating, revoking and recovery are
  never restricted, so an account can always read its data and get back under
  the limit.

```text
GET /v1/entitlement
  -> { "free_devices", "device_limit"?, "devices", "source"?, "expires_at"? }
PUT /v1/entitlement/code   { "code" }
PUT /v1/entitlement/store  { "store": "app_store" | "play", "token" }
```

All three need a session, and the `PUT`s answer like the `GET`. `device_limit`
is absent when there is no limit; `source` is `trial`, `code`, `app_store` or
`play`; `expires_at` is given for a trial only. The server confirms a purchase
with its issuer before binding it, asks again about daily, and lets a purchase
move to another account only 30 days after it was last bound. It stores a
digest of the purchase identifier and what the issuer must be shown to confirm
it again. It stores no name, e-mail address or payment details.

Confirming a purchase needs certificate and signature checks, so
`apps/sync-server/internal/issuer` may import cryptographic packages that the
rest of the server may not. In exchange it may not import the storage, service,
handler or wire packages, and so has no path to user records. Entitlements take
no part in trust between devices: a server that lies about them can only deny
service.

## Not implemented yet

- Tombstones are never expired on the server.
- Replaced record files are never removed from WebDAV storage.
- Attachments and direct device-to-device transport do not exist.

See also [SECURITY.md](SECURITY.md) for reporting a vulnerability and `deploy/`
for deployment examples.
