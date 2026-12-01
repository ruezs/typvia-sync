# Contributing

This repository is assembled from a larger private one, so a pull request is
reviewed here and applied there; your commit keeps your authorship.

Useful: bug reports with a reproduction, fixes to the server and the
encryption library, tests for the security properties, and improvements to
the deployment templates. Open an issue before starting anything large.

## Checks

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cd apps/sync-server && gofmt -l . && go vet ./... && go test ./...
```

## Rules

- The server handles ciphertext and metadata only. A change that gives it a
  key or a way to decrypt is not accepted.
- Algorithms are fixed by `SECURITY_MODEL.md`. A change to a format or to the
  protocol updates that document or `PROTOCOL.md` in the same pull request.
- No real keys, tokens, passwords or personal data in code, tests or logs.
  Use values that are obviously fake.
- Every source file starts with the notice of its directory's licence:
  MPL-2.0 under `crates/crypto` and `deploy`, AGPL-3.0 under
  `apps/sync-server`. Copy it from a neighbouring file.
- Commit subjects are `<type>: <short description>`, imperative, 72
  characters or fewer, one purpose per commit.

By opening a pull request you agree that your contribution is licensed under
the licence of the path it touches, and you certify its origin under the
[Developer Certificate of Origin](https://developercertificate.org/): sign
off each commit with `git commit -s`.

Participation is governed by the [Code of Conduct](CODE_OF_CONDUCT.md).
