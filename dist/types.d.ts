export type Severity = "low" | "medium" | "high" | "critical";
export declare const SEVERITY_RANK: Readonly<Record<Severity, number>>;
export type FindingCategory = "config-poisoning" | "env-override" | "command-injection" | "mcp-config" | "agent-hook" | "permission-bypass" | "workflow-security" | "secret-exfiltration" | "symlink-escape" | "lifecycle-script" | "instruction-file" | "unicode-smuggling" | "bidi-trojan" | "hidden-content" | "delimiter-escape" | "encoded-payload" | "prompt-injection-heuristic" | "input-limit";
export type OutputFormat = "text" | "json" | "sarif" | "markdown";
export type ScanMode = "workspace" | "diff" | "staged";
export interface Finding {
    readonly ruleId: string;
    readonly severity: Severity;
    readonly category: FindingCategory;
    readonly message: string;
    readonly file?: string;
    readonly line?: number;
    readonly column?: number;
    readonly snippet?: string;
    readonly remediation?: string;
    readonly confidence: "deterministic" | "heuristic";
    readonly references?: readonly string[];
}
export interface GateConfig {
    readonly failOn: Severity;
    readonly allowedMcpServers: readonly string[];
    readonly allowedEnvVars: readonly string[];
    readonly allowInstructionChanges: boolean;
    readonly allowWorkflowChanges: boolean;
    readonly allowLifecycleScriptChanges: boolean;
    readonly ignoredPaths: readonly string[];
    readonly disabledRules: readonly string[];
    readonly maxFileBytes: number;
    readonly maxFiles: number;
    readonly maxInputBytes: number;
    readonly scanAllFiles: boolean;
}
export interface ScanOptions {
    readonly repoRoot: string;
    readonly mode?: ScanMode;
    readonly baseRef?: string;
    readonly headRef?: string;
    readonly config?: Partial<GateConfig>;
}
export interface ScanResult {
    readonly mode: ScanMode;
    readonly repoRoot: string;
    readonly baseRef?: string;
    readonly headRef?: string;
    readonly scannedFiles: number;
    readonly skippedFiles: number;
    readonly findings: readonly Finding[];
    readonly durationMs: number;
}
export interface SanitizeOptions {
    readonly source?: string;
    readonly wrap?: "none" | "nonce";
    readonly nonce?: string;
    readonly stripHtmlComments?: boolean;
    readonly stripHiddenHtmlBlocks?: boolean;
    readonly stripInvisibleUnicode?: boolean;
    readonly stripAnsi?: boolean;
    readonly neutralizeDelimiters?: boolean;
    readonly maxInputBytes?: number;
    readonly disabledRules?: readonly string[];
}
export interface SanitizeStats {
    readonly inputBytes: number;
    readonly outputBytes: number;
    readonly unicodeTagsRemoved: number;
    readonly invisibleCharsRemoved: number;
    readonly bidiCharsRemoved: number;
    readonly controlCharsRemoved: number;
    readonly ansiSequencesRemoved: number;
    readonly htmlCommentsRemoved: number;
    readonly hiddenBlocksRemoved: number;
    readonly delimitersNeutralized: number;
    readonly boundaryTagsEscaped: number;
    readonly truncated: boolean;
}
export interface SanitizeResult {
    readonly source: string;
    readonly sanitizedText: string;
    readonly wrappedText: string;
    readonly nonce?: string;
    readonly findings: readonly Finding[];
    readonly stats: SanitizeStats;
}
export interface GateSummary {
    readonly total: number;
    readonly critical: number;
    readonly high: number;
    readonly medium: number;
    readonly low: number;
    readonly failOn: Severity;
    readonly blocked: boolean;
}
export interface GateReport {
    readonly version: string;
    readonly generatedAt: string;
    readonly configSource: "default" | "base-ref" | "file" | "inputs";
    readonly scan?: ScanResult;
    readonly sanitize?: SanitizeResult;
    readonly findings: readonly Finding[];
    readonly summary: GateSummary;
}
export declare function isSeverity(value: string): value is Severity;
export declare function meetsSeverityThreshold(severity: Severity, threshold: Severity): boolean;
export declare function summarizeFindings(findings: readonly Finding[], failOn: Severity): GateSummary;
export declare function sortFindings(findings: readonly Finding[]): Finding[];
