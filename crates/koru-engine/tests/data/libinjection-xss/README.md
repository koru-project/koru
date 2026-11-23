Test data for the XSS detector (`koru_engine::detect::xss`), a port of
libinjection (https://github.com/libinjection/libinjection, BSD-3-Clause).

- `html5/test-html5-*.txt`: copied unmodified from libinjection `tests/`.
  Format: `--TEST--` / `--INPUT--` / `--EXPECTED--`, evaluated as
  libinjection's `src/testdriver.c` does (tokenizer in the data state).
- `golden-verdicts.tsv`: inputs (hex) with the verdicts of the C reference,
  overall and per context. Regenerate with `tests/xss_differential.rs` and
  `KORU_XSS_GOLDEN_OUT`.
- `diff/xss_ref_cli.c`: the C side of the differential test. It is compiled
  against a libinjection checkout outside this repository.
