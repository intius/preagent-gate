import { type GateReport, type OutputFormat } from "./types.js";
/**
 * Formats a GateReport as human-readable plain text with control characters neutralized.
 */
export declare function formatText(report: GateReport): string;
/**
 * Formats a GateReport as pretty-printed JSON.
 */
export declare function formatJson(report: GateReport): string;
/**
 * Formats a GateReport as a valid SARIF 2.1.0 document suitable for GitHub Code Scanning.
 */
export declare function formatSarif(report: GateReport): string;
/**
 * Formats a GateReport as a GitHub Job Summary Markdown table with strictly
 * escaped table cells (preventing HTML and Markdown injection) capped at 100 rows.
 */
export declare function formatMarkdown(report: GateReport): string;
/**
 * Formats a GateReport in the requested output format.
 */
export declare function formatReport(report: GateReport, format: OutputFormat): string;
