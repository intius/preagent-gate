import { type Finding, type GateConfig, type ScanOptions, type ScanResult } from "./types.js";
/**
 * Runs text-based security rules for a single repository-relative path and file content.
 */
export declare function scanTextRulesForFile(relPath: string, content: string, config: GateConfig, options?: {
    readonly isDiffAdded?: boolean;
}): Finding[];
/**
 * Scans a repository in `workspace`, `diff`, or `staged` mode for agent
 * configuration poisoning, dangerous env overrides, command injection,
 * untrusted MCP servers, agent hooks, permission bypasses, GitHub workflow
 * vulnerabilities, secret exfiltration, lifecycle-script tampering, and
 * symlink escapes.
 */
export declare function scanRepository(options: ScanOptions): ScanResult;
