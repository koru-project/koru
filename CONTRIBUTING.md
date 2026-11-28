# Contributing to koru

Thank you for looking. Bug reports, false positives, missed attacks,
documentation fixes and code are all welcome.

For anything that could let an attacker past koru or bring it down, do not
open an issue: see [SECURITY.md](SECURITY.md).

## Reporting

- **A harmless request was blocked** (false positive), or **an attack got
  through**: open an issue with the request (a `curl` command is ideal),
  the event koru logged if there was one, and the site's `mode` and
  `threshold`. Take out anything private first.
- **A bug**: the version or commit, the smallest configuration that shows
  it, what you did, what you expected, what happened.
- **An idea**: open an issue before writing much code. koru says no to
  some things on purpose (see "What it does not do" in the README and
  `docs/design.md`), and it is cheaper to find out early.

## Building

You need Rust 1.89 or newer, Node 22 and `corepack` (it ships with Node
and provides pnpm).

```sh
(cd ui && corepack pnpm install && corepack pnpm build)   # the admin interface, embedded into the binary
cargo build --release
./target/release/koru check -c koru.example.toml
```

Without the first step koru builds and runs, with the admin API but no
interface.

## Testing

```sh
cargo test
cargo clippy --all-targets
(cd ui && corepack pnpm test)
scripts/smoke.sh          # and the other scripts/*-test.sh
```

The end-to-end scripts each start koru and throwaway upstreams on
loopback ports, and need a release build, `python3`, `curl` and `openssl`;
a few need Docker (the README lists which). CI runs all of this on every
pull request.

A change is done when:

- `cargo test` and `cargo clippy --all-targets` pass without warnings;
- the behaviour has a test: a unit test beside the code, and for anything
  a request can observe, a check in the matching `scripts/*-test.sh` (or
  a new script, listed in the README);
- what a user can set is documented in `koru.example.toml` and the
  README, and how it works in `docs/design.md`;
- text in the admin interface is in both `ui/src/locales/en.json` and
  `tr.json`.

## How the code is laid out

`docs/design.md` says what each directory holds and where a change goes.
The rules that are not obvious from reading the code:

- **A module per concern.** A new feature gets its own file rather than a
  few hundred lines in an existing one.
- **Built-in lists are data, not code**: they live in `data/*.ron` and are
  read at start. What users configure is TOML.
- **No `unsafe`.** The workspace forbids it.
- **No `unwrap()` outside tests** (clippy warns). Say what cannot happen
  with `expect`, or handle it.
- **The repository is not formatted with rustfmt.** Please do not
  reformat files you touch; keep to the style around your change.
- **Comments say why**, not what. Error messages say what is wrong and
  what to do about it.
- **Nothing private in logs.** A new field in an event or the access log
  must respect `log_query`, `log_path` and header masking.

## Licensing of contributions

koru is under the GNU Affero General Public License, version 3 only
(AGPL-3.0-only), and contributions are accepted under the same licence:
what you submit for inclusion is licensed under its terms, without
further conditions. There is no CLA; you keep the copyright of your work.
The koru name is covered separately by [TRADEMARK.md](TRADEMARK.md).

Sign your commits off (`git commit -s`), which adds a `Signed-off-by`
line and certifies the [Developer Certificate of Origin](https://developercertificate.org/):
that you wrote the change or have the right to submit it.

Code from elsewhere:

- Only code whose licence is compatible with AGPL-3.0-only, and only
  with attribution: say where it is from in the pull request, keep its
  notice, and add it to `NOTICE`. Permissive licences (MIT, BSD,
  Apache-2.0, ISC) are fine. Code under "GPL-2.0-only" or under a
  non-commercial or source-available licence is not.
- New dependencies should be under a permissive licence, so that koru's
  parts stay usable on their own.

## Pull requests

- One change per pull request, with a description of what it does and
  why. Small ones are reviewed sooner.
- Keep unrelated clean-ups out; send them separately.
- If you used an AI assistant, you are still the author: read, understand
  and test what you send, and make sure none of it is copied from
  somewhere it may not be.
