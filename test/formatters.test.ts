import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  formatJson,
  formatMarkdown,
  formatReport,
  formatSarif,
  formatText,
} from "../src/formatters.js";
import { summarizeFindings, type Finding, type GateReport } from "../src/types.js";

function makeReport(findings: readonly Finding[], failOn: GateReport["summary"]["failOn"] = "high"): GateReport {
  return {
    version: "0.1.0",
    generatedAt: "2026-12-19T18:00:00.000Z",
    configSource: "default",
    scan: {
      mode: "diff",
      repoRoot: "/repo",
      baseRef: "origin/main",
      headRef: "HEAD",
      scannedFiles: 12,
      skippedFiles: 1,
      findings,
      durationMs: 42,
    },
    sanitize: {
      source: "github_issue",
      sanitizedText: "clean",
      wrappedText: "<untrusted_input_0123456789abcdef source=\"github_issue\">\nclean\n</untrusted_input_0123456789abcdef>",
      nonce: "0123456789abcdef",
      findings: [],
      stats: {
        inputBytes: 120,
        outputBytes: 180,
        unicodeTagsRemoved: 0,
        invisibleCharsRemoved: 0,
        bidiCharsRemoved: 0,
        controlCharsRemoved: 0,
        ansiSequencesRemoved: 0,
        htmlCommentsRemoved: 0,
        hiddenBlocksRemoved: 0,
        delimitersNeutralized: 0,
        boundaryTagsEscaped: 0,
        truncated: false,
      },
    },
    findings,
    summary: summarizeFindings(findings, failOn),
  };
}

describe("formatters", () => {
  const sampleFindings: Finding[] = [
    {
      ruleId: "PAG-UNI-001",
      severity: "critical",
      category: "unicode-smuggling",
      message: "Detected Unicode Tag smuggling.",
      file: ".claude\\settings.json",
      line: 3,
      column: 5,
      snippet: "Decoded tag text: \"evil\"",
      remediation: "Strip tag characters.",
      confidence: "deterministic",
      references: ["https://example.com/advisory"],
    },
    {
      ruleId: "PAG-UNI-001",
      severity: "high",
      category: "unicode-smuggling",
      message: "Second occurrence of same rule.",
      file: "./src/index.ts",
      line: 10,
      confidence: "deterministic",
    },
    {
      ruleId: "PAG-HID-001",
      severity: "medium",
      category: "hidden-content",
      message: "Hidden HTML comment found.",
      confidence: "deterministic",
    },
    {
      ruleId: "PAG-INFO-001",
      severity: "low",
      category: "instruction-file",
      message: "Minor note.",
      file: "README.md",
      line: 1,
      confidence: "heuristic",
    },
  ];

  it("formatReport dispatches to all four formats", () => {
    const report = makeReport(sampleFindings);
    assert.equal(formatReport(report, "text"), formatText(report));
    assert.equal(formatReport(report, "json"), formatJson(report));
    assert.equal(formatReport(report, "sarif"), formatSarif(report));
    assert.equal(formatReport(report, "markdown"), formatMarkdown(report));
  });

  it("formatText outputs verdict, stats, findings, and neutralizes control chars", () => {
    const dirty: Finding[] = [
      {
        ruleId: "PAG-UNI-004",
        severity: "high",
        category: "unicode-smuggling",
        message: "Bad \x1b[31mANSI\x1b[0m\nline",
        file: "issue.md",
        line: 2,
        snippet: "\x1b[2Jclear",
        remediation: "Strip ANSI.",
        confidence: "deterministic",
      },
    ];
    const blockedText = formatText(makeReport(dirty));
    assert.ok(blockedText.includes("BLOCKED"));
    assert.ok(blockedText.includes("[HIGH] PAG-UNI-004"));
    assert.ok(blockedText.includes("issue.md:2"));
    assert.equal(blockedText.includes("\x1b"), false);

    const cleanText = formatText(makeReport([]));
    assert.ok(cleanText.includes("PASSED"));
    assert.ok(cleanText.includes("No security findings detected."));
  });

  it("formatJson emits valid JSON matching the report", () => {
    const report = makeReport(sampleFindings);
    const parsed = JSON.parse(formatJson(report)) as GateReport;
    assert.equal(parsed.version, "0.1.0");
    assert.equal(parsed.summary.blocked, true);
    assert.equal(parsed.findings.length, 4);
  });

  it("formatSarif emits valid SARIF 2.1.0 with unique rules, severity mapping, normalized URIs, and deterministic SHA-256 fingerprints", () => {
    const report = makeReport(sampleFindings);
    const sarif1 = formatSarif(report);
    const sarif2 = formatSarif(report);
    assert.equal(sarif1, sarif2);

    const parsed = JSON.parse(sarif1) as {
      $schema: string;
      version: string;
      runs: Array<{
        tool: {
          driver: {
            name: string;
            version: string;
            informationUri: string;
            rules: Array<{
              id: string;
              defaultConfiguration: { level: string };
            }>;
          };
        };
        results: Array<{
          ruleId: string;
          ruleIndex: number;
          level: string;
          message: { text: string };
          locations: Array<{
            physicalLocation: {
              artifactLocation: { uri: string };
              region?: { startLine: number; startColumn?: number; snippet?: { text: string } };
            };
          }>;
          partialFingerprints: { primaryLocationLineHash: string };
        }>;
      }>;
    };

    assert.equal(parsed.$schema, "https://json.schemastore.org/sarif-2.1.0.json");
    assert.equal(parsed.version, "2.1.0");
    assert.equal(parsed.runs.length, 1);

    const run = parsed.runs[0]!;
    assert.equal(run.tool.driver.name, "preagent-gate");
    assert.equal(run.tool.driver.version, "0.1.0");
    assert.equal(run.tool.driver.informationUri, "https://github.com/intius/preagent-gate");

    // 4 findings across 3 unique ruleIds
    assert.equal(run.tool.driver.rules.length, 3);
    assert.deepEqual(
      run.tool.driver.rules.map((r) => r.id),
      ["PAG-UNI-001", "PAG-HID-001", "PAG-INFO-001"],
    );

    assert.equal(run.results.length, 4);
    assert.equal(run.results[0]!.level, "error"); // critical
    assert.equal(run.results[1]!.level, "error"); // high
    assert.equal(run.results[2]!.level, "warning"); // medium
    assert.equal(run.results[3]!.level, "note"); // low

    // Normalized paths (Windows backslash -> forward slash, leading ./ stripped, fallback URI when omitted)
    assert.equal(run.results[0]!.locations[0]!.physicalLocation.artifactLocation.uri, ".claude/settings.json");
    assert.equal(run.results[0]!.locations[0]!.physicalLocation.region?.startLine, 3);
    assert.equal(run.results[0]!.locations[0]!.physicalLocation.region?.startColumn, 5);
    assert.equal(run.results[1]!.locations[0]!.physicalLocation.artifactLocation.uri, "src/index.ts");
    assert.equal(run.results[2]!.locations[0]!.physicalLocation.artifactLocation.uri, "github_issue");

    // Deterministic SHA-256 hex fingerprints
    for (const r of run.results) {
      assert.match(r.partialFingerprints.primaryLocationLineHash, /^[0-9a-f]{64}$/);
    }
    assert.notEqual(
      run.results[0]!.partialFingerprints.primaryLocationLineHash,
      run.results[1]!.partialFingerprints.primaryLocationLineHash,
    );
  });

  it("formatMarkdown escapes HTML/Markdown injection in cells and caps output at 100 rows with overflow note", () => {
    const injectionFinding: Finding = {
      ruleId: "PAG-HID-002",
      severity: "high",
      category: "hidden-content",
      file: "a|b<script>alert(1)</script>.md",
      line: 7,
      message: "Line1\nLine2 | <img src=x onerror=alert(1)> [click](https://evil.test) `code`",
      confidence: "deterministic",
    };

    const md = formatMarkdown(makeReport([injectionFinding]));
    assert.ok(md.includes("## preagent-gate: BLOCKED"));
    assert.equal(md.includes("<script>"), false);
    assert.equal(md.includes("<img"), false);
    assert.ok(md.includes("&lt;script&gt;"));
    assert.ok(md.includes("&lt;img src=x onerror=alert(1)&gt;"));
    assert.ok(md.includes("\\|"));
    assert.ok(md.includes("\\[click\\]"));

    // Verify table row is a single line with exact 6 pipes (5 columns)
    const findingRow = md.split("\n").find((line) => line.includes("PAG-HID-002"));
    assert.ok(findingRow !== undefined);
    // Count unescaped pipes
    const unescapedPipes = findingRow.replaceAll("\\|", "").split("|").length - 1;
    assert.equal(unescapedPipes, 6);

    // Test 100-row cap + overflow note
    const manyFindings: Finding[] = Array.from({ length: 125 }, (_, i) => ({
      ruleId: "PAG-INJ-001",
      severity: "high" as const,
      category: "prompt-injection-heuristic" as const,
      file: `file-${i}.md`,
      line: i + 1,
      message: `Finding #${i + 1}`,
      confidence: "heuristic" as const,
    }));

    const cappedMd = formatMarkdown(makeReport(manyFindings));
    const tableDataRows = cappedMd
      .split("\n")
      .filter((line) => line.startsWith("| HIGH | PAG-INJ-001 |"));
    assert.equal(tableDataRows.length, 100);
    assert.ok(cappedMd.includes("Showing first 100 of 125 findings (25 more omitted)."));

    // Clean report (0 findings) for Markdown and SARIF
    const emptyMd = formatMarkdown(makeReport([]));
    assert.ok(emptyMd.includes("## preagent-gate: PASSED"));
    assert.ok(emptyMd.includes("No security findings detected."));

    const emptySarif = JSON.parse(formatSarif(makeReport([]))) as {
      version: string;
      runs: Array<{ tool: { driver: { rules: unknown[] } }; results: unknown[] }>;
    };
    assert.equal(emptySarif.version, "2.1.0");
    assert.equal(emptySarif.runs[0]!.tool.driver.rules.length, 0);
    assert.equal(emptySarif.runs[0]!.results.length, 0);
  });

  it("prevents backslash-pipe GFM breakout, escapes raw Bidi/Cf chars in text & markdown, and emits RFC 3986 SARIF URIs (#20)", () => {
    const adversarial: Finding = {
      ruleId: "PAG-BIDI-001",
      severity: "critical",
      category: "bidi-trojan",
      file: "dir with spaces/file#1?v=2%3\\[x]\\.ts",
      line: 4,
      message: "Breakout \\| cell and raw RLO \u202Eevil\u202C plus \u2066iso\u2069 \u200Fmark \u206Acf \uFFF9ann",
      snippet: `tag ${String.fromCodePoint(0xe0041)} and \u202Eraw`,
      remediation: "Remove \u202Ebidi",
      confidence: "deterministic",
    };

    const report = makeReport([adversarial]);

    // 1. Markdown cell escaping: \ escaped BEFORE | so \| becomes \\\| (no table breakout)
    const md = formatMarkdown(report);
    const findingRow = md.split("\n").find((line) => line.includes("PAG-BIDI-001"));
    assert.ok(findingRow !== undefined);
    assert.ok(findingRow.includes("\\\\\\|"), `Expected escaped backslash-pipe in row: ${findingRow}`);
    // Strip escaped backslashes first, then escaped pipes, to verify exact 6 cell-delimiting pipes
    const unescapedPipes = findingRow.replaceAll("\\\\", "").replaceAll("\\|", "").split("|").length - 1;
    assert.equal(unescapedPipes, 6);

    // 2. No raw Bidi or Cf characters in formatText or formatMarkdown
    const text = formatText(report);
    const forbidden = ["\u202E", "\u202C", "\u2066", "\u2069", "\u200F", "\u206A", "\uFFF9", String.fromCodePoint(0xe0041)];
    for (const ch of forbidden) {
      assert.equal(text.includes(ch), false, `formatText leaked raw char U+${ch.codePointAt(0)!.toString(16)}`);
      assert.equal(md.includes(ch), false, `formatMarkdown leaked raw char U+${ch.codePointAt(0)!.toString(16)}`);
    }
    assert.ok(text.includes("\\u202e"));
    assert.ok(text.includes("\\u{e0041}"));

    // 3. SARIF 2.1.0 RFC 3986 percent-encoded URI segments with '/' preserved
    const sarif = JSON.parse(formatSarif(report)) as {
      runs: Array<{
        results: Array<{
          locations: Array<{ physicalLocation: { artifactLocation: { uri: string } } }>;
        }>;
      }>;
    };
    const uri = sarif.runs[0]!.results[0]!.locations[0]!.physicalLocation.artifactLocation.uri;
    assert.equal(uri, "dir%20with%20spaces/file%231%3Fv%3D2%253/%5Bx%5D/.ts");
    // Verify valid relative URI reference (can resolve against a base URL cleanly)
    const resolved = new URL(uri, "file:///repo/");
    assert.equal(resolved.pathname, "/repo/dir%20with%20spaces/file%231%3Fv%3D2%253/%5Bx%5D/.ts");
  });
});
