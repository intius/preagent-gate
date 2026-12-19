import { randomBytes } from "node:crypto";
import { execFileSync } from "node:child_process";
import { appendFileSync, closeSync, openSync, readSync, writeFileSync } from "node:fs";
import path from "node:path";
import { assertSafeGitRef, loadConfig } from "./config.js";
import { formatReport } from "./formatters.js";
import { scanRepository } from "./repoScanner.js";
import { sanitizeText } from "./sanitizer.js";
import { isSeverity, sortFindings, summarizeFindings, } from "./types.js";
const VERSION = "0.1.0";
function getRawInput(name) {
    const exactKey = `INPUT_${name.toUpperCase()}`;
    const envKey = `INPUT_${name.replaceAll("-", "_").toUpperCase()}`;
    const exactVal = process.env[exactKey];
    if (exactVal !== undefined && exactVal !== "")
        return exactVal;
    const envVal = process.env[envKey];
    if (envVal !== undefined && envVal !== "")
        return envVal;
    return exactVal ?? envVal ?? "";
}
function getInput(name) {
    return getRawInput(name).trim();
}
function hasInput(name) {
    const exactKey = `INPUT_${name.toUpperCase()}`;
    const envKey = `INPUT_${name.replaceAll("-", "_").toUpperCase()}`;
    return exactKey in process.env || envKey in process.env;
}
function readFileBounded(filePath, maxBytes) {
    const limit = maxBytes + 1024;
    const fd = openSync(filePath, "r");
    try {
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
    finally {
        closeSync(fd);
    }
}
function tryResolveGitCommit(repoRoot, ref) {
    try {
        const safe = assertSafeGitRef(ref);
        return execFileSync("git", ["rev-parse", "--verify", "--quiet", `${safe}^{commit}`], {
            cwd: repoRoot,
            encoding: "utf8",
            stdio: ["ignore", "pipe", "ignore"],
        }).trim() || undefined;
    }
    catch {
        return undefined;
    }
}
function setOutput(name, value) {
    const outputPath = process.env["GITHUB_OUTPUT"];
    if (!outputPath)
        return;
    let delimiter = `PAG_EOF_${randomBytes(12).toString("hex")}`;
    while (value.includes(delimiter)) {
        delimiter = `PAG_EOF_${randomBytes(12).toString("hex")}`;
    }
    appendFileSync(outputPath, `${name}<<${delimiter}\n${value}\n${delimiter}\n`, "utf8");
}
function parseBool(raw, fallback) {
    if (raw === "")
        return fallback;
    const lower = raw.toLowerCase();
    if (lower === "true" || lower === "1" || lower === "yes")
        return true;
    if (lower === "false" || lower === "0" || lower === "no")
        return false;
    throw new Error(`Invalid boolean value "${raw}"`);
}
function parseFormat(raw) {
    if (raw === "")
        return "markdown";
    if (raw === "text" || raw === "json" || raw === "sarif" || raw === "markdown")
        return raw;
    throw new Error(`Invalid format "${raw}". Expected text|json|sarif|markdown.`);
}
function parseFailOn(raw) {
    if (raw === "")
        return undefined;
    if (isSeverity(raw))
        return raw;
    throw new Error(`Invalid fail-on "${raw}". Expected low|medium|high|critical.`);
}
function emitAnnotations(report) {
    for (const f of report.findings.slice(0, 50)) {
        const level = f.severity === "critical" || f.severity === "high"
            ? "error"
            : f.severity === "medium"
                ? "warning"
                : "notice";
        const locParts = [];
        if (f.file)
            locParts.push(`file=${escapeWorkflowProperty(f.file)}`);
        if (f.line)
            locParts.push(`line=${f.line}`);
        if (f.column)
            locParts.push(`col=${f.column}`);
        locParts.push(`title=${escapeWorkflowProperty(`${f.ruleId} (${f.severity})`)}`);
        const message = escapeWorkflowData(f.message);
        process.stdout.write(`::${level} ${locParts.join(",")}::${message}\n`);
    }
}
function escapeWorkflowData(value) {
    return value.replaceAll("%", "%25").replaceAll("\r", "%0D").replaceAll("\n", "%0A");
}
function escapeWorkflowProperty(value) {
    return escapeWorkflowData(value).replaceAll(":", "%3A").replaceAll(",", "%2C");
}
function run() {
    const workspace = process.env["GITHUB_WORKSPACE"] || process.cwd();
    const repoRoot = path.resolve(workspace, getInput("path") || ".");
    const requestedMode = getInput("mode") || "auto";
    const explicitBaseRef = getInput("base-ref");
    const headRef = getInput("head-ref") || "HEAD";
    const envBaseRef = process.env["GITHUB_BASE_REF"] ?? "";
    let effectiveBaseRef = explicitBaseRef ||
        (requestedMode === "diff" || (requestedMode === "auto" && envBaseRef) ? envBaseRef : "");
    let mode;
    if (requestedMode === "auto") {
        if (effectiveBaseRef !== "") {
            const localCommit = tryResolveGitCommit(repoRoot, effectiveBaseRef);
            const originCandidate = effectiveBaseRef.startsWith("origin/")
                ? undefined
                : tryResolveGitCommit(repoRoot, `origin/${effectiveBaseRef}`);
            const resolvedBaseRef = localCommit !== undefined
                ? effectiveBaseRef
                : originCandidate !== undefined
                    ? `origin/${effectiveBaseRef}`
                    : effectiveBaseRef;
            const baseCommit = localCommit ?? originCandidate;
            const headCommit = tryResolveGitCommit(repoRoot, headRef);
            if (baseCommit !== undefined && headCommit !== undefined && baseCommit === headCommit) {
                process.stdout.write(`::notice title=preagent-gate mode fallback::base ref "${resolvedBaseRef}" and "${headRef}" point to the same commit (${headCommit.slice(0, 12)}); falling back to workspace scan.\n`);
                mode = "workspace";
                effectiveBaseRef = "";
            }
            else if (baseCommit === undefined) {
                process.stdout.write(`::notice title=preagent-gate mode fallback::base ref "${effectiveBaseRef}" is unavailable in this checkout; falling back to workspace scan.\n`);
                mode = "workspace";
                effectiveBaseRef = "";
            }
            else {
                mode = "diff";
                effectiveBaseRef = resolvedBaseRef;
            }
        }
        else {
            mode = "workspace";
        }
    }
    else if (requestedMode === "workspace" || requestedMode === "diff" || requestedMode === "staged") {
        mode = requestedMode;
        if (mode === "diff" && effectiveBaseRef !== "" && !explicitBaseRef) {
            if (tryResolveGitCommit(repoRoot, effectiveBaseRef) === undefined &&
                !effectiveBaseRef.startsWith("origin/") &&
                tryResolveGitCommit(repoRoot, `origin/${effectiveBaseRef}`) !== undefined) {
                effectiveBaseRef = `origin/${effectiveBaseRef}`;
            }
        }
    }
    else {
        throw new Error(`Invalid mode "${requestedMode}". Expected auto|workspace|diff|staged.`);
    }
    const configPath = getInput("config-path");
    const failOnOverride = parseFailOn(getInput("fail-on"));
    const format = parseFormat(getInput("format"));
    const writeSummary = parseBool(getInput("write-summary"), true);
    const scanAllFiles = parseBool(getInput("scan-all"), false);
    const sarifFile = getInput("sarif-file");
    const reportFile = getInput("report-file");
    const sanitizedFile = getInput("sanitized-file");
    const inputFile = getInput("input-file");
    const inputText = getRawInput("input-text");
    const inputTextProvided = hasInput("input-text");
    const inputSource = getInput("input-source") || "github_input";
    const wrapInput = getInput("wrap") || "nonce";
    if (wrapInput !== "nonce" && wrapInput !== "none") {
        throw new Error(`Invalid wrap "${wrapInput}". Expected nonce|none.`);
    }
    const loaded = loadConfig({
        repoRoot,
        ...(configPath !== "" ? { configPath } : {}),
        ...(mode === "diff" && effectiveBaseRef !== "" ? { baseRef: effectiveBaseRef } : {}),
        overrides: {
            ...(failOnOverride !== undefined ? { failOn: failOnOverride } : {}),
            ...(scanAllFiles ? { scanAllFiles: true } : {}),
        },
    });
    const config = loaded.config;
    const scanResult = scanRepository({
        repoRoot,
        mode,
        ...(effectiveBaseRef !== "" ? { baseRef: effectiveBaseRef } : {}),
        headRef,
        config,
    });
    let sanitizeResult;
    if (inputFile !== "" || inputText !== "" || sanitizedFile !== "" || inputTextProvided) {
        const raw = inputFile !== ""
            ? readFileBounded(path.resolve(workspace, inputFile), config.maxInputBytes)
            : inputText;
        sanitizeResult = sanitizeText(raw, {
            source: inputSource,
            wrap: wrapInput,
            maxInputBytes: config.maxInputBytes,
            disabledRules: config.disabledRules,
        });
        if (sanitizedFile !== "") {
            const resolvedSanitized = path.resolve(workspace, sanitizedFile);
            writeFileSync(resolvedSanitized, sanitizeResult.wrappedText, "utf8");
            setOutput("sanitized-file", resolvedSanitized);
        }
        if (Buffer.byteLength(sanitizeResult.wrappedText, "utf8") <= 256_000) {
            setOutput("sanitized-text", sanitizeResult.wrappedText);
        }
        if (sanitizeResult.nonce) {
            setOutput("nonce", sanitizeResult.nonce);
        }
    }
    const allFindings = sortFindings([
        ...scanResult.findings,
        ...(sanitizeResult?.findings ?? []),
    ]);
    const summary = summarizeFindings(allFindings, config.failOn);
    const report = {
        version: VERSION,
        generatedAt: new Date().toISOString(),
        configSource: loaded.source,
        scan: scanResult,
        ...(sanitizeResult !== undefined ? { sanitize: sanitizeResult } : {}),
        findings: allFindings,
        summary,
    };
    if (sarifFile !== "") {
        const resolvedSarif = path.resolve(workspace, sarifFile);
        writeFileSync(resolvedSarif, formatReport(report, "sarif"), "utf8");
        setOutput("sarif-file", resolvedSarif);
    }
    const rendered = formatReport(report, format);
    if (reportFile !== "") {
        writeFileSync(path.resolve(workspace, reportFile), rendered, "utf8");
    }
    if (writeSummary) {
        const summaryPath = process.env["GITHUB_STEP_SUMMARY"];
        if (summaryPath) {
            appendFileSync(summaryPath, `${formatReport(report, "markdown")}\n`, "utf8");
        }
    }
    emitAnnotations(report);
    setOutput("blocked", summary.blocked ? "true" : "false");
    setOutput("findings-count", String(summary.total));
    setOutput("critical-count", String(summary.critical));
    setOutput("high-count", String(summary.high));
    setOutput("medium-count", String(summary.medium));
    setOutput("low-count", String(summary.low));
    process.stdout.write(`${formatReport(report, "text")}\n`);
    if (summary.blocked) {
        process.exitCode = 1;
    }
}
try {
    run();
}
catch (err) {
    process.stdout.write(`::error title=preagent-gate error::${escapeWorkflowData(err instanceof Error ? err.message : String(err))}\n`);
    process.exitCode = 2;
}
