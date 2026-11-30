## Agent skills

### Issue tracker

Issues live in this repo's GitLab Issues (GitHub is a public mirror), managed via the `glab` CLI. See `docs/agents/issue-tracker.md`.

### Triage labels

Default five-role vocabulary (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`). See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: one `CONTEXT.md` + `docs/adr/` at the repo root. See `docs/agents/domain.md`.

## Project

Python CLI (`cert-helper`) packaged with uv; code in `src/cert_helper/` (`cli.py`; `formats.py` writes certificate output formats; `chain.py` picks the leaf and orders its chain), tests in `tests/`.

- Setup: `uv sync`. Tests: `uv run pytest`. Lint/format: `uv run ruff check .` and `uv run ruff format .`.
- Never touch the repo-root `out/` directory or `settings.yaml`: they hold real private keys and organisation data. Smoke-test with `--output-dir` and `--settings` pointing into `./.scratch/`.
- Keep committed files organisation-neutral; the repo is mirrored publicly.

## Scratch files
- Put temporary files, throwaway scripts and intermediate output in `./.scratch/` (create it if missing). Never write to `/tmp`.
- Run commands from the project root. Avoid chained `cd`s and subshells.

