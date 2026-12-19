import { createHash } from "node:crypto";
import { SEVERITY_RANK, } from "./types.js";
const SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json";
const INFORMATION_URI = "https://github.com/intius/preagent-gate";
const MAX_MARKDOWN_ROWS = 100;
function severityToSarifLevel(severity) {
    if (severity === "critical" || severity === "high")
        return "error";
    if (severity === "medium")
        return "warning";
    return "note";
}
function severityToSecurityScore(severity) {
    if (severity === "critical")
        return "9.5";
    if (severity === "high")
        return "8.0";
    if (severity === "medium")
        return "5.5";
    return "2.5";
}
const UNICODE_CF_RE = /^\p{Cf}$/u;
function isBidiOrFormatChar(cp, ch) {
    if ((cp >= 0x202a && cp <= 0x202e) ||
        (cp >= 0x2066 && cp <= 0x2069) ||
        cp === 0x061c ||
        cp === 0x200e ||
        cp === 0x200f ||
        cp === 0x2028 ||
        cp === 0x2029) {
        return true;
    }
    return cp >= 0x00ad && UNICODE_CF_RE.test(ch);
}
function stripUnsafeControlForDisplay(value) {
    let out = "";
    for (let i = 0; i < value.length;) {
        const cp = value.codePointAt(i);
        const step = cp > 0xffff ? 2 : 1;
        const ch = step === 2 ? value.slice(i, i + 2) : value[i];
        if (cp === 0x1b) {
            // Skip ESC so terminal control sequences cannot be injected via findings
            out += "\\x1b";
        }
        else if (cp === 0x0a || cp === 0x0d) {
            out += " ";
        }
        else if (cp === 0x09) {
            out += " ";
        }
        else if (cp < 0x20 || cp === 0x7f || (cp >= 0x80 && cp <= 0x9f)) {
            out += `\\x${cp.toString(16).padStart(2, "0")}`;
        }
        else if (isBidiOrFormatChar(cp, ch)) {
            out +=
                cp <= 0xffff
                    ? `\\u${cp.toString(16).padStart(4, "0")}`
                    : `\\u{${cp.toString(16)}}`;
        }
        else {
            out += ch;
        }
        i += step;
    }
    return out;
}
function formatLocation(finding) {
    if (finding.file === undefined || finding.file.length === 0)
        return "";
    let loc = stripUnsafeControlForDisplay(finding.file);
    if (finding.line !== undefined) {
        loc += `:${finding.line}`;
        if (finding.column !== undefined) {
            loc += `:${finding.column}`;
        }
    }
    return loc;
}
function encodeSarifSegment(segment) {
    try {
        return encodeURIComponent(segment);
    }
    catch {
        const safe = segment.replace(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g, "\uFFFD");
        return encodeURIComponent(safe);
    }
}
function normalizeSarifUri(rawPath) {
    let uri = rawPath.replaceAll("\\", "/").trim();
    while (uri.startsWith("./")) {
        uri = uri.slice(2);
    }
    if (uri.length === 0)
        return "untrusted_input";
    return uri
        .split("/")
        .map((segment) => encodeSarifSegment(segment))
        .join("/");
}
function computePrimaryLocationLineHash(finding, normalizedUri) {
    const payload = [
        finding.ruleId,
        normalizedUri,
        String(finding.line ?? 0),
        String(finding.column ?? 0),
        finding.category,
        finding.message,
        finding.snippet ?? "",
    ].join("\0");
    return createHash("sha256").update(payload, "utf8").digest("hex");
}
function escapeMarkdownCell(raw) {
    const collapsed = stripUnsafeControlForDisplay(raw).replace(/\s+/g, " ").trim();
    return collapsed
        .replaceAll("\\", "\\\\")
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll("|", "\\|")
        .replaceAll("`", "\\`")
        .replaceAll("[", "\\[")
        .replaceAll("]", "\\]");
}
/**
 * Formats a GateReport as human-readable plain text with control characters neutralized.
 */
export function formatText(report) {
    const lines = [];
    const verdict = report.summary.blocked ? "BLOCKED" : "PASSED";
    lines.push(`preagent-gate v${stripUnsafeControlForDisplay(report.version)} — ${verdict} (fail-on: ${report.summary.failOn})`);
    lines.push(`Findings: ${report.summary.total} total (critical: ${report.summary.critical}, high: ${report.summary.high}, medium: ${report.summary.medium}, low: ${report.summary.low})`);
    if (report.scan !== undefined) {
        const refPart = report.scan.baseRef !== undefined
            ? ` base=${stripUnsafeControlForDisplay(report.scan.baseRef)} head=${stripUnsafeControlForDisplay(report.scan.headRef ?? "HEAD")}`
            : "";
        lines.push(`Scan: mode=${report.scan.mode}${refPart} scanned=${report.scan.scannedFiles} skipped=${report.scan.skippedFiles} duration=${report.scan.durationMs}ms`);
    }
    if (report.sanitize !== undefined) {
        const s = report.sanitize.stats;
        lines.push(`Sanitize: source=${stripUnsafeControlForDisplay(report.sanitize.source)} bytes=${s.inputBytes}->${s.outputBytes} truncated=${String(s.truncated)} tags=${s.unicodeTagsRemoved} bidi=${s.bidiCharsRemoved} invisible=${s.invisibleCharsRemoved} comments=${s.htmlCommentsRemoved} hidden=${s.hiddenBlocksRemoved} delimiters=${s.delimitersNeutralized} escapedBoundaries=${s.boundaryTagsEscaped}`);
    }
    if (report.findings.length === 0) {
        lines.push("");
        lines.push("No security findings detected.");
        return lines.join("\n");
    }
    lines.push("");
    for (const f of report.findings) {
        const sev = f.severity.toUpperCase().padEnd(8);
        const loc = formatLocation(f);
        const locSuffix = loc.length > 0 ? ` @ ${loc}` : "";
        lines.push(`[${sev.trim()}] ${stripUnsafeControlForDisplay(f.ruleId)} (${f.category}, ${f.confidence})${locSuffix}`);
        lines.push(`  ${stripUnsafeControlForDisplay(f.message)}`);
        if (f.snippet !== undefined && f.snippet.length > 0) {
            lines.push(`  snippet: ${stripUnsafeControlForDisplay(f.snippet)}`);
        }
        if (f.remediation !== undefined && f.remediation.length > 0) {
            lines.push(`  remediation: ${stripUnsafeControlForDisplay(f.remediation)}`);
        }
    }
    return lines.join("\n");
}
/**
 * Formats a GateReport as pretty-printed JSON.
 */
export function formatJson(report) {
    return JSON.stringify(report, null, 2);
}
/**
 * Formats a GateReport as a valid SARIF 2.1.0 document suitable for GitHub Code Scanning.
 */
export function formatSarif(report) {
    const ruleMap = new Map();
    for (const f of report.findings) {
        const existing = ruleMap.get(f.ruleId);
        if (existing === undefined) {
            const acc = {
                id: f.ruleId,
                category: f.category,
                maxSeverity: f.severity,
                shortDescription: `${f.ruleId}: ${f.category}`,
                ...(f.remediation !== undefined ? { remediation: f.remediation } : {}),
                references: new Set(f.references ?? []),
            };
            ruleMap.set(f.ruleId, acc);
        }
        else {
            if (SEVERITY_RANK[f.severity] > SEVERITY_RANK[existing.maxSeverity]) {
                existing.maxSeverity = f.severity;
            }
            if (f.references !== undefined) {
                for (const ref of f.references)
                    existing.references.add(ref);
            }
        }
    }
    const orderedRules = [...ruleMap.values()];
    const ruleIndexMap = new Map();
    const sarifRules = orderedRules.map((rule, idx) => {
        ruleIndexMap.set(rule.id, idx);
        return {
            id: rule.id,
            name: rule.id,
            shortDescription: { text: rule.shortDescription },
            fullDescription: {
                text: rule.remediation ?? `Security rule ${rule.id} in category ${rule.category}.`,
            },
            ...(rule.remediation !== undefined ? { help: { text: rule.remediation } } : {}),
            defaultConfiguration: {
                level: severityToSarifLevel(rule.maxSeverity),
            },
            properties: {
                category: rule.category,
                severity: rule.maxSeverity,
                "security-severity": severityToSecurityScore(rule.maxSeverity),
                tags: ["security", "preagent-gate", rule.category],
                ...(rule.references.size > 0 ? { references: [...rule.references] } : {}),
            },
        };
    });
    const fallbackSource = report.sanitize?.source ?? "untrusted_input";
    const sarifResults = report.findings.map((f) => {
        const uri = normalizeSarifUri(f.file ?? fallbackSource);
        const hasRegion = f.line !== undefined || f.column !== undefined || (f.snippet !== undefined && f.snippet.length > 0);
        const region = hasRegion
            ? {
                startLine: f.line !== undefined ? Math.max(1, f.line) : 1,
                ...(f.column !== undefined ? { startColumn: Math.max(1, f.column) } : {}),
                ...(f.snippet !== undefined && f.snippet.length > 0 ? { snippet: { text: f.snippet } } : {}),
            }
            : undefined;
        return {
            ruleId: f.ruleId,
            ruleIndex: ruleIndexMap.get(f.ruleId) ?? 0,
            level: severityToSarifLevel(f.severity),
            message: { text: f.message },
            locations: [
                {
                    physicalLocation: {
                        artifactLocation: { uri },
                        ...(region !== undefined ? { region } : {}),
                    },
                },
            ],
            partialFingerprints: {
                primaryLocationLineHash: computePrimaryLocationLineHash(f, uri),
            },
            properties: {
                severity: f.severity,
                category: f.category,
                confidence: f.confidence,
                ...(f.remediation !== undefined ? { remediation: f.remediation } : {}),
                ...(f.references !== undefined && f.references.length > 0 ? { references: f.references } : {}),
            },
        };
    });
    const sarifLog = {
        $schema: SARIF_SCHEMA,
        version: "2.1.0",
        runs: [
            {
                tool: {
                    driver: {
                        name: "preagent-gate",
                        version: report.version,
                        informationUri: INFORMATION_URI,
                        rules: sarifRules,
                    },
                },
                invocations: [
                    {
                        executionSuccessful: true,
                        endTimeUtc: report.generatedAt,
                    },
                ],
                results: sarifResults,
            },
        ],
    };
    return JSON.stringify(sarifLog, null, 2);
}
/**
 * Formats a GateReport as a GitHub Job Summary Markdown table with strictly
 * escaped table cells (preventing HTML and Markdown injection) capped at 100 rows.
 */
export function formatMarkdown(report) {
    const verdict = report.summary.blocked ? "BLOCKED" : "PASSED";
    const lines = [];
    lines.push(`## preagent-gate: ${verdict}`);
    lines.push("");
    lines.push(`**Verdict:** ${verdict} | **Fail-on:** \`${report.summary.failOn}\` | **Version:** \`${escapeMarkdownCell(report.version)}\``);
    lines.push("");
    lines.push("| Critical | High | Medium | Low | Total |");
    lines.push("| --- | --- | --- | --- | --- |");
    lines.push(`| ${report.summary.critical} | ${report.summary.high} | ${report.summary.medium} | ${report.summary.low} | ${report.summary.total} |`);
    if (report.scan !== undefined) {
        lines.push("");
        const refNote = report.scan.baseRef !== undefined
            ? ` (\`${escapeMarkdownCell(report.scan.baseRef)}\` .. \`${escapeMarkdownCell(report.scan.headRef ?? "HEAD")}\`)`
            : "";
        lines.push(`**Repository scan:** mode \`${report.scan.mode}\`${refNote} — ${report.scan.scannedFiles} scanned, ${report.scan.skippedFiles} skipped (${report.scan.durationMs}ms).`);
    }
    if (report.sanitize !== undefined) {
        const s = report.sanitize.stats;
        lines.push("");
        lines.push(`**Input sanitization:** source \`${escapeMarkdownCell(report.sanitize.source)}\` — ${s.inputBytes} -> ${s.outputBytes} bytes (truncated: ${String(s.truncated)}, delimiters neutralized: ${s.delimitersNeutralized}, boundaries escaped: ${s.boundaryTagsEscaped}).`);
    }
    lines.push("");
    if (report.findings.length === 0) {
        lines.push("No security findings detected.");
        return lines.join("\n");
    }
    lines.push("| Severity | Rule | Category | Location | Message |");
    lines.push("| --- | --- | --- | --- | --- |");
    const visibleFindings = report.findings.slice(0, MAX_MARKDOWN_ROWS);
    for (const f of visibleFindings) {
        const sevCell = escapeMarkdownCell(f.severity.toUpperCase());
        const ruleCell = escapeMarkdownCell(f.ruleId);
        const catCell = escapeMarkdownCell(f.category);
        const locRaw = formatLocation(f);
        const locCell = locRaw.length > 0 ? escapeMarkdownCell(locRaw) : "-";
        const msgCell = escapeMarkdownCell(f.message);
        lines.push(`| ${sevCell} | ${ruleCell} | ${catCell} | ${locCell} | ${msgCell} |`);
    }
    if (report.findings.length > MAX_MARKDOWN_ROWS) {
        const omitted = report.findings.length - MAX_MARKDOWN_ROWS;
        lines.push("");
        lines.push(`_Showing first ${MAX_MARKDOWN_ROWS} of ${report.findings.length} findings (${omitted} more omitted)._`);
    }
    return lines.join("\n");
}
/**
 * Formats a GateReport in the requested output format.
 */
export function formatReport(report, format) {
    switch (format) {
        case "text":
            return formatText(report);
        case "json":
            return formatJson(report);
        case "sarif":
            return formatSarif(report);
        case "markdown":
            return formatMarkdown(report);
        default: {
            const exhaustive = format;
            throw new Error(`Unsupported output format: ${String(exhaustive)}`);
        }
    }
}
