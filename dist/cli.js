#!/usr/bin/env node
import { closeSync, openSync, readSync, writeFileSync } from "node:fs";
import path from "node:path";
import { loadConfig } from "./config.js";
import { formatReport } from "./formatters.js";
import { scanRepository } from "./repoScanner.js";
import { sanitizeText } from "./sanitizer.js";
import { isSeverity, sortFindings, summarizeFindings, } from "./types.js";
export const VERSION = "0.1.0";
const USAGE = `preagent-gate v${VERSION} — Zero-dependency pre-agent security gate for CI coding agents

Usage:
  preagent-gate scan [path] [options]
  preagent-gate sanitize [file|-] [options]
  preagent-gate check [options]

Commands:
  scan       Scan a repository or PR diff for agent config poisoning, hooks, MCP servers,
             dangerous env overrides, workflow script injection, symlink escapes, and
             lifecycle-script tampering (CVE-2026-12537 class).
  sanitize   Strip invisible Unicode smuggling, bidi overrides, HTML comments/hidden blocks,
             ANSI sequences, and role-delimiter escapes from untrusted text, wrapping the
             output in a random-nonce quarantine boundary.
  check      Run both repository scan and optional untrusted-input sanitization as one gate.

Common options:
  --repo <path>          Repository root directory (default: .)
  --mode <mode>          workspace | diff | staged (default: diff when --base is set, else workspace)
  --base <ref>           Trusted base git ref for diff mode (also pins .preagent-gate.json)
  --head <ref>           Target git ref for diff mode (default: HEAD)
  --staged               Shorthand for --mode staged
  --config <file>        Explicit path to .preagent-gate.json
  --input <file|->       Untrusted text file (or - for stdin) to sanitize in check/sanitize
  --source <label>       Source label on the quarantine envelope (default: untrusted_input)
  --wrap <nonce|none>    Quarantine wrapper mode (default: nonce)
  --out <file>           Write sanitized/wrapped text to a file
  --format <fmt>         text | json | sarif | markdown (default: text)
  --report-file <file>   Also write formatted report to a file
  --sarif-file <file>    Also write a SARIF 2.1.0 report to a file
  --fail-on <severity>   low | medium | high | critical (default: config value or high)
  --scan-all             Scan all files in workspace mode (not just agent/CI/config files)
  --strict               Exit non-zero when findings meet --fail-on (default: true for scan/check)
  --no-fail              Always exit 0 (report only)
  -v, --version          Print version and exit
  -h, --help             Show this help and exit

Exit codes:
  0  Passed (no findings at or above --fail-on threshold)
  1  Blocked (one or more findings at or above --fail-on threshold)
  2  CLI usage or runtime error
`;
function parseArgs(argv) {
    const args = [...argv];
    if (args.length === 0)
        return { command: "help", positional: [], flags: new Map() };
    const first = args[0];
    if (first === "-h" || first === "--help")
        return { command: "help", positional: [], flags: new Map() };
    if (first === "-v" || first === "--version")
        return { command: "version", positional: [], flags: new Map() };
    let command;
    let start = 1;
    if (first === "scan" || first === "sanitize" || first === "check") {
        command = first;
    }
    else {
        throw new Error(`Unknown command "${first}". Expected scan, sanitize, or check.`);
    }
    const valueFlags = new Set([
        "repo",
        "mode",
        "base",
        "head",
        "config",
        "input",
        "source",
        "wrap",
        "out",
        "format",
        "report-file",
        "sarif-file",
        "fail-on",
    ]);
    const boolFlags = new Set(["staged", "scan-all", "strict", "no-fail", "help", "version"]);
    const positional = [];
    const flags = new Map();
    for (let i = start; i < args.length; i++) {
        const token = args[i];
        if (token === "--") {
            positional.push(...args.slice(i + 1));
            break;
        }
        if (token === "-h")
            return { command: "help", positional: [], flags };
        if (token === "-v")
            return { command: "version", positional: [], flags };
        if (token.startsWith("--")) {
            const eq = token.indexOf("=");
            const name = eq === -1 ? token.slice(2) : token.slice(2, eq);
            const inlineVal = eq === -1 ? undefined : token.slice(eq + 1);
            if (valueFlags.has(name)) {
                if (inlineVal !== undefined) {
                    flags.set(name, inlineVal);
                }
                else {
                    const next = args[i + 1];
                    if (next === undefined) {
                        throw new Error(`Flag --${name} requires a value`);
                    }
                    flags.set(name, next);
                    i++;
                }
            }
            else if (boolFlags.has(name)) {
                if (name === "help")
                    return { command: "help", positional: [], flags };
                if (name === "version")
                    return { command: "version", positional: [], flags };
                flags.set(name, true);
            }
            else {
                throw new Error(`Unknown flag --${name}`);
            }
        }
        else {
            positional.push(token);
        }
    }
    return { command, positional, flags };
}
function getStringFlag(flags, name) {
    const val = flags.get(name);
    return typeof val === "string" ? val : undefined;
}
function parseFormat(raw) {
    if (raw === undefined)
        return "text";
    if (raw === "text" || raw === "json" || raw === "sarif" || raw === "markdown")
        return raw;
    throw new Error(`Invalid --format "${raw}". Expected text|json|sarif|markdown.`);
}
function parseMode(raw, staged, baseRef) {
    if (staged)
        return "staged";
    if (raw === undefined)
        return baseRef ? "diff" : "workspace";
    if (raw === "workspace" || raw === "diff" || raw === "staged")
        return raw;
    throw new Error(`Invalid --mode "${raw}". Expected workspace|diff|staged.`);
}
function parseFailOn(raw) {
    if (raw === undefined)
        return undefined;
    if (isSeverity(raw))
        return raw;
    throw new Error(`Invalid --fail-on "${raw}". Expected low|medium|high|critical.`);
}
function parseWrap(raw) {
    if (raw === undefined || raw === "nonce")
        return "nonce";
    if (raw === "none")
        return "none";
    throw new Error(`Invalid --wrap "${raw}". Expected nonce|none.`);
}
function readBoundedFromFd(fd, maxBytes) {
    const limit = maxBytes + 1024;
    const chunks = [];
    let total = 0;
    const chunkSize = Math.min(64 * 1024, limit);
    while (total < limit) {
        const buf = Buffer.allocUnsafe(Math.min(chunkSize, limit - total));
        const read = readSync(fd, buf, 0, buf.length, null);
        if (read === 0)
            break;
        chunks.push(buf.subarray(0, read));
        total += read;
    }
    return Buffer.concat(chunks, total).toString("utf8");
}
function readUntrustedInput(inputTarget, maxBytes) {
    if (inputTarget === "-") {
        return readBoundedFromFd(0, maxBytes);
    }
    const fd = openSync(path.resolve(inputTarget), "r");
    try {
        return readBoundedFromFd(fd, maxBytes);
    }
    finally {
        closeSync(fd);
    }
}
function main(argv) {
    const parsed = parseArgs(argv);
    if (parsed.command === "help") {
        process.stdout.write(USAGE);
        return 0;
    }
    if (parsed.command === "version") {
        process.stdout.write(`${VERSION}\n`);
        return 0;
    }
    const format = parseFormat(getStringFlag(parsed.flags, "format"));
    const failOnOverride = parseFailOn(getStringFlag(parsed.flags, "fail-on"));
    const wrap = parseWrap(getStringFlag(parsed.flags, "wrap"));
    const source = getStringFlag(parsed.flags, "source") ?? "untrusted_input";
    const outPath = getStringFlag(parsed.flags, "out");
    const reportFile = getStringFlag(parsed.flags, "report-file");
    const sarifFile = getStringFlag(parsed.flags, "sarif-file");
    const noFail = parsed.flags.has("no-fail");
    const strictFlag = parsed.flags.has("strict");
    const shouldFail = !noFail && (parsed.command !== "sanitize" || strictFlag);
    const repoRoot = path.resolve(getStringFlag(parsed.flags, "repo") ??
        (parsed.command === "scan" && parsed.positional[0] ? parsed.positional[0] : "."));
    const baseRef = getStringFlag(parsed.flags, "base");
    const headRef = getStringFlag(parsed.flags, "head");
    const configPath = getStringFlag(parsed.flags, "config");
    const scanAll = parsed.flags.has("scan-all");
    const mode = parseMode(getStringFlag(parsed.flags, "mode"), parsed.flags.has("staged"), baseRef);
    const loaded = loadConfig({
        repoRoot,
        ...(configPath !== undefined ? { configPath } : {}),
        ...(mode === "diff" && baseRef !== undefined ? { baseRef } : {}),
        overrides: {
            ...(failOnOverride !== undefined ? { failOn: failOnOverride } : {}),
            ...(scanAll ? { scanAllFiles: true } : {}),
        },
    });
    const config = loaded.config;
    let scanResult;
    let sanitizeResult;
    if (parsed.command === "scan" || parsed.command === "check") {
        scanResult = scanRepository({
            repoRoot,
            mode,
            ...(baseRef !== undefined ? { baseRef } : {}),
            ...(headRef !== undefined ? { headRef } : {}),
            config,
        });
    }
    const inputArg = getStringFlag(parsed.flags, "input") ??
        (parsed.command === "sanitize" ? (parsed.positional[0] ?? "-") : undefined);
    if (parsed.command === "sanitize" || (parsed.command === "check" && inputArg !== undefined)) {
        const raw = readUntrustedInput(inputArg ?? "-", config.maxInputBytes);
        sanitizeResult = sanitizeText(raw, {
            source,
            wrap,
            maxInputBytes: config.maxInputBytes,
            disabledRules: config.disabledRules,
        });
        if (outPath !== undefined) {
            writeFileSync(path.resolve(outPath), sanitizeResult.wrappedText, "utf8");
        }
    }
    const allFindings = sortFindings([
        ...(scanResult?.findings ?? []),
        ...(sanitizeResult?.findings ?? []),
    ]);
    const summary = summarizeFindings(allFindings, config.failOn);
    const report = {
        version: VERSION,
        generatedAt: new Date().toISOString(),
        configSource: loaded.source,
        ...(scanResult !== undefined ? { scan: scanResult } : {}),
        ...(sanitizeResult !== undefined ? { sanitize: sanitizeResult } : {}),
        findings: allFindings,
        summary,
    };
    if (sarifFile !== undefined) {
        writeFileSync(path.resolve(sarifFile), formatReport(report, "sarif"), "utf8");
    }
    const rendered = formatReport(report, format);
    if (reportFile !== undefined) {
        writeFileSync(path.resolve(reportFile), rendered, "utf8");
    }
    if (parsed.command === "sanitize" && outPath === undefined && format === "text") {
        process.stdout.write(sanitizeResult?.wrappedText ?? "");
        process.stdout.write("\n");
        if (allFindings.length > 0) {
            process.stderr.write(`${rendered}\n`);
        }
    }
    else {
        process.stdout.write(`${rendered}\n`);
    }
    return shouldFail && summary.blocked ? 1 : 0;
}
try {
    const code = main(process.argv.slice(2));
    process.exitCode = code;
}
catch (err) {
    process.stderr.write(`preagent-gate error: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exitCode = 2;
}
