# Fuzzing the engine

Coverage-guided fuzz targets for the code that reads attacker-controlled
bytes. They need a nightly toolchain and `cargo-fuzz`:

    rustup toolchain install nightly --profile minimal
    cargo install cargo-fuzz --locked

Run one from this directory:

    cargo +nightly fuzz run request -- -max_total_time=600 -timeout=10

| Target | What it drives |
|---|---|
| `request` | The lenient raw HTTP parser, extraction of every body format (form, JSON, XML, multipart), decoding and all detectors, through `Engine::inspect`. |
| `value` | One value straight into every detector for every kind of location, with no decoding in between. |
| `decode` | The decode tree, asserting its bounds (variant count, depth, original first). |

A panic is a bug. So is a `timeout-*` artifact: `-timeout=10` turns an
input that stalls the engine into a finding, which is how a
denial-of-service through a quadratic scan shows up.

Reproduce a finding with `cargo +nightly fuzz run <target> artifacts/<target>/<file>`
and add the input as a seed in `crates/koru-engine/tests/robustness.rs`,
which is the always-on, stable-toolchain counterpart of these targets and
runs with `cargo test`.
