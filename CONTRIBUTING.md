# Contributing

Contributions are welcome, especially stack-specific migration guides, deterministic sensor rules, and verified before/after examples.

## Setup Local Hooks

Install the versioned git hooks before committing or pushing:

```bash
make hooks
```

Run the full local gate (gofmt, cross-OS vet, race-enabled Go tests, skill/doc validation, and example scans):

```bash
make check
```

## What to Contribute

- **Stack guides (`guides/`):** Keep guides concise (under 120 lines), practical, and backed by verifiable commands or code. End each guide with a copy-pasteable AI-Assisted prompt.
- **Sensor rules (`internal/rules/rules.go`):** New patterns must target real cryptographic calls or configs, carry a valid CWE ID, avoid flagging documentation or comments, and map to a CNSA 2.0 or NIST PQC target.
- **Examples (`examples/`):** Pair every `before/` vulnerable fixture with an `after/` crypto-agile or hybrid-TLS equivalent that passes `go run ./cmd/pqc scan examples/after --fail-on high`.
- **Agent skills (`skills/`):** Follow the `SKILL.md` frontmatter convention (`name` matching folder name, `description` <= 1024 characters) and validate with `go run ./cmd/pqc validate`.

## Code & Attribution Rules

- Keep Go source files under `cmd/` and `internal/` focused by domain and at or below 300 lines and 10 functions per file.
- Keep `go.mod` dependency-free (Go 1.25+ standard library only) so anyone can run `go run ./cmd/pqc` and `make check` with zero third-party setup.
- Commits and PRs must reflect human contributors only. Do not add AI agent co-author trailers.
