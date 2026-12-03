#!/usr/bin/env python3
"""Validate Agent Skills frontmatter, required docs, and Python file-size limits."""

from pathlib import Path
import re
import sys
from typing import List, Tuple

MAX_PY_LINES = 300
MAX_DESC_CHARS = 1024
FRONTMATTER_RE = re.compile(r"\A---\s*\n(.*?)\n---\s*\n", re.DOTALL)


def parse_frontmatter(text: str) -> Tuple[str, str]:
    """Extract (name, description) from SKILL.md YAML frontmatter using stdlib only."""
    match = FRONTMATTER_RE.match(text)
    if not match:
        return "", ""
    block = match.group(1)
    name = ""
    desc_lines: List[str] = []
    in_desc = False
    for line in block.splitlines():
        if line.startswith("name:"):
            in_desc = False
            name = line.split(":", 1)[1].strip().strip("\"'")
        elif line.startswith("description:"):
            raw = line.split(":", 1)[1].strip()
            in_desc = raw in (">", "|", ">-", "|-")
            if not in_desc:
                desc_lines.append(raw.strip("\"'"))
        elif in_desc and (line.startswith("  ") or not line.strip()):
            desc_lines.append(line.strip())
        else:
            in_desc = False
    return name, " ".join(part for part in desc_lines if part).strip()


def validate_skills(repo_root: Path) -> List[str]:
    """Check every skills/*/SKILL.md has valid frontmatter matching its directory."""
    errors: List[str] = []
    skills_dir = repo_root / "skills"
    if not skills_dir.is_dir():
        return ["Missing skills/ directory"]
    skill_dirs = sorted(p for p in skills_dir.iterdir() if p.is_dir())
    if not skill_dirs:
        return ["No skill folders found under skills/"]
    for folder in skill_dirs:
        skill_file = folder / "SKILL.md"
        if not skill_file.is_file():
            errors.append(f"Missing {skill_file.relative_to(repo_root)}")
            continue
        name, desc = parse_frontmatter(skill_file.read_text(encoding="utf-8"))
        if name != folder.name:
            errors.append(f"{skill_file.relative_to(repo_root)}: frontmatter name '{name}' != folder '{folder.name}'")
        if not desc:
            errors.append(f"{skill_file.relative_to(repo_root)}: missing description")
        elif len(desc) > MAX_DESC_CHARS:
            errors.append(f"{skill_file.relative_to(repo_root)}: description exceeds {MAX_DESC_CHARS} chars")
    return errors


def validate_python_limits(repo_root: Path) -> List[str]:
    """Enforce <= 300 lines on all Python files in sensors/ and tests/."""
    errors: List[str] = []
    for folder_name in ("sensors", "tests"):
        folder = repo_root / folder_name
        if not folder.is_dir():
            continue
        for py_file in sorted(folder.glob("*.py")):
            line_count = len(py_file.read_text(encoding="utf-8").splitlines())
            if line_count > MAX_PY_LINES:
                errors.append(f"{py_file.relative_to(repo_root)}: {line_count} lines > limit {MAX_PY_LINES}")
    return errors


def validate_required_docs(repo_root: Path) -> List[str]:
    """Ensure core repository entrypoints exist."""
    errors: List[str] = []
    for rel in ("README.md", "README.pt-BR.md", "AGENTS.md", "LICENSE", "SECURITY.md"):
        if not (repo_root / rel).is_file():
            errors.append(f"Missing required file: {rel}")
    return errors


def main() -> int:
    """Run all repository validations."""
    repo_root = Path(__file__).resolve().parent.parent
    errors = (
        validate_required_docs(repo_root)
        + validate_skills(repo_root)
        + validate_python_limits(repo_root)
    )
    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1
    print("PASS: skills frontmatter, required docs, and Python line limits validated.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
