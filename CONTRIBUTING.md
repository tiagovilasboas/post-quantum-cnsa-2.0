# Contributing

Contributions are welcome, especially stack-specific migration guides, deterministic sensor rules, and verified before/after examples.

## Setup Local Hooks

Install the versioned git hooks before committing or pushing:

```bash
make hooks
```

Run the full local gate (unit tests, skill validation, and example scans):

```bash
make check
```

## What to Contribute

- **Stack guides (`guides/`):** Keep guides concise (under 120 lines), practical, and backed by verifiable commands or code. End each guide with a copy-pasteable AI-Assisted prompt.
- **Sensor rules (`sensors/rules.py`):** New patterns must target real cryptographic calls or configs, avoid flagging documentation or comments, and map to a CNSA 2.0 or NIST PQC target.
- **Examples (`examples/`):** Pair every `before/` vulnerable fixture with an `after/` crypto-agile or hybrid-TLS equivalent that passes `python3 sensors/scan.py --fail-on high`.
- **Agent skills (`skills/`):** Follow the `SKILL.md` frontmatter convention (`name` matching folder name, `description` <= 1024 characters) and validate with `python3 sensors/validate_skills.py`.

## Code & Attribution Rules

- Keep Python modules under `sensors/` and `tests/` focused by domain and at or below 300 lines and 10 functions per file.
- Use Python 3 standard library only for sensors and tests so anyone can run `make check` with zero dependency setup.
- Commits and PRs must reflect human contributors only. Do not add AI agent co-author trailers.
