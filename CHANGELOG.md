# Changelog

All notable changes to this project are documented here.

## [0.1.0] - 2026-12-19

### Added
- Zero-dependency TypeScript core (Node 22+/24+) with `scan`, `sanitize`, and `check` CLI commands.
- Repository & PR diff config-poisoning scanner covering `.gemini/.env` (CVE-2026-12537 class), `.claude/**`, `.codex/config.toml`, `.mcp.json`, `.cursor/**`, `.vscode/tasks.json`, `.githooks/**`, `.github/workflows/**`, instruction files, `package.json` lifecycle scripts, and symlink escapes (`120000` git mode + OS `lstat`).
- Base-ref config pinning (`git show <baseRef>:.preagent-gate.json`) so untrusted PRs cannot weaken their own gate policy.
- Safe zero-dependency JSONC, dotenv, and TOML-lite parsers.
- Untrusted text sanitizer removing Unicode Tag smuggling (`U+E0000..U+E007F`), variation-selector smuggling, bidi Trojan Source overrides/isolates, zero-width chars, ANSI CSI/OSC sequences, HTML comments (including nested/split/unclosed), hidden HTML blocks, Markdown directive comments, and chat/role delimiter escapes.
- Encoded base64/hex suspicious-payload inspection and clearly labeled indirect prompt-injection heuristics.
- Random-nonce XML quarantine envelope with boundary-tag breakout escaping.
- `text`, `json`, `markdown`, and **SARIF 2.1.0** formatters (with HTML/table escaping and deterministic SHA-256 fingerprints).
- Node 24 GitHub Action (`action.yml`) with random-delimiter `GITHUB_OUTPUT`, annotations, and Job Summary support.
