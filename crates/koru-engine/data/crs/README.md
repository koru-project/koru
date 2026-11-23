# Word lists from the OWASP Core Rule Set

The files in this directory come from the [OWASP CRS](https://github.com/coreruleset/coreruleset)
project and are distributed under the Apache License 2.0 (see `LICENSE`).
Copyright (c) 2006-2020 Trustwave and contributors, (c) 2021-2026 CRS project.
Taken from commit 2de4afca0aab985fd1bca8d23f0425c771235758.

- `*.data` are copied unchanged from `rules/`.
- `commands.txt` is derived: the command names in
  `regex-assembly/include/{unix-shell-4andup,unix-shell-upto3,unix-shell-noarguments,windows-commands}.ra`
  with the suffix markers removed, lower-cased, sorted and de-duplicated.

koru uses them as plain word lists. The CRS rules themselves are not used.
