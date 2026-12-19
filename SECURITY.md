# Security Policy

## Reporting a Vulnerability

If you find a bypass, parser crash, ReDoS vector, symlink escape, or output-injection issue in `preagent-gate`, please report it privately via GitHub Security Advisories (**Security → Advisories → Report a vulnerability**) rather than opening a public issue.

Please include:
- Affected version or commit SHA
- Minimal reproduction input or git diff
- Expected vs. actual exit code / findings / sanitized output

## Threat Model & Honest Boundaries

`preagent-gate` is a **deterministic pre-execution defense-in-depth layer**. It is designed to:
- Block workspace/PR config-poisoning attacks before an agent harness starts (e.g., `.gemini/.env` command substitution in CVE-2026-12537, poisoned `.mcp.json` / `.claude/settings.json` / `.codex/config.toml`, symlink escapes, workflow script injection).
- Strip invisible Unicode smuggling, bidi overrides, HTML comments/hidden blocks, ANSI sequences, and known role-delimiter escapes from untrusted text.
- Wrap untrusted text inside a random-nonce quarantine boundary that prevents tag breakouts.

It does **not** claim to eliminate all indirect prompt injection or replace:
- OS/container sandboxing (e.g., microVMs, read-only rootfs, network egress allowlists)
- Least-privilege CI tokens and short-lived credentials
- Human approval gates for untrusted forks and destructive operations
- Keeping agent CLIs patched (e.g., Gemini CLI `>= 0.39.1`, `run-gemini-cli >= 0.1.22`)
