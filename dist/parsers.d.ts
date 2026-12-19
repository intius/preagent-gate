export type JsoncParseResult = {
    readonly ok: true;
    readonly value: unknown;
    readonly duplicateKeys?: readonly string[];
} | {
    readonly ok: false;
    readonly error: string;
};
export interface DotEnvEntry {
    readonly key: string;
    readonly value: string;
    readonly rawValue: string;
    readonly line: number;
    readonly truncated?: boolean;
}
export interface DotEnvBareLine {
    readonly line: number;
    readonly text: string;
}
export interface DotEnvParseResult {
    readonly entries: readonly DotEnvEntry[];
    readonly bareLines: readonly DotEnvBareLine[];
    readonly truncated: boolean;
    readonly truncationLine?: number;
    readonly truncationReason?: string;
}
export interface TomlEntry {
    readonly section: string;
    readonly key: string;
    readonly value: string;
    readonly rawValue: string;
    readonly line: number;
}
export interface TomlTableNode {
    readonly kind: "table";
    readonly entries: Map<string, TomlNode>;
    readonly line: number;
}
export interface TomlArrayNode {
    readonly kind: "array";
    readonly items: TomlNode[];
    readonly line: number;
}
export interface TomlScalarNode {
    readonly kind: "scalar";
    readonly value: string;
    readonly rawValue: string;
    readonly line: number;
}
export type TomlNode = TomlTableNode | TomlArrayNode | TomlScalarNode;
export interface TomlTreeResult {
    readonly root: TomlTableNode;
    readonly truncated: boolean;
    readonly truncationLine?: number;
    readonly truncationReason?: string;
}
export interface JsonStringEntry {
    readonly path: string;
    readonly value: string;
}
/**
 * Strips `//` line comments and closed `/* ... *\/` block comments outside of
 * double-quoted strings while preserving newlines so line numbers remain aligned.
 * Safe for malformed JSONC fallback scanning (never throws; leaves unclosed
 * block comment content visible so payloads cannot hide behind an unclosed `/*`).
 */
export declare function stripJsoncComments(text: string): string;
/**
 * Safe bounded JSON/JSONC parser.
 * Strips UTF-8 BOM, // and /* *\/ comments outside strings, and trailing commas
 * before } or ] using linear-time character scans (no regex backtracking),
 * and reports duplicate object keys so callers can fail closed.
 */
export declare function parseJsonc(text: string): JsoncParseResult;
/**
 * Detailed `.env` parser that:
 * - Joins POSIX `\`-newline continuations outside comments/single quotes
 * - Preserves full RHS including any shell code after a closing quote (`FOO=""$(id)`, `FOO="x"; id`)
 * - Only strips `#` inline comments when preceded by whitespace (preserving `FOO=#$(id)`)
 * - Collects non-comment bare lines without `=` for shell injection scanning
 * - Reports truncation when `MAX_LINES`, `MAX_MULTILINE_SPAN`, or `MAX_VALUE_CHARS` is exceeded
 */
export declare function parseDotEnvDetailed(text: string): DotEnvParseResult;
/**
 * Parses `.env` files while preserving `rawValue` so shell metacharacters,
 * command substitutions (`$(...)`, backticks), chaining (`;`, `|`, `&&`, `||`),
 * trailing shell code after quotes, and parameter expansions (`${...}`) can be
 * inspected accurately.
 */
export declare function parseDotEnv(text: string): DotEnvEntry[];
/**
 * Parses a TOML dotted/quoted key expression into distinct unescaped segments.
 * Preserves dots inside quoted segments so `"evil.env"` stays `["evil.env"]`
 * and never collides with `evil.env` (`["evil", "env"]`).
 */
export declare function parseTomlKeySegments(raw: string): string[];
/**
 * Full tree-building zero-dependency TOML parser that preserves quoted key
 * segments as distinct keys (avoiding `"evil.env"` vs `evil.env` collisions),
 * expands dotted keys and nested inline tables `{ ... }` uniformly, and
 * decodes `\uXXXX` / `\UXXXXXXXX` escapes in basic strings and keys.
 */
export declare function parseTomlTree(text: string): TomlTreeResult;
/**
 * Lightweight zero-dependency TOML parser covering tables (`[section]`),
 * array-of-tables (`[[section]]`), dotted/quoted keys, inline comments,
 * single/double/triple-quoted strings (including `\uXXXX`/`\UXXXXXXXX`),
 * and multiline arrays/inline tables.
 */
export declare function parseTomlLite(text: string): TomlEntry[];
/**
 * Parses a TOML inline table literal like `{ LD_PRELOAD = "/tmp/a.so", "X" = 'y' }`.
 */
export declare function parseTomlInlineTable(raw: string): Array<{
    key: string;
    value: string;
    rawValue: string;
}>;
/**
 * Parses a TOML array literal like `["-c", "id"]` into string items.
 */
export declare function parseTomlStringArray(raw: string): string[];
/**
 * Bounded depth and node-count walker that extracts every string leaf
 * together with its JSON path.
 */
export declare function extractJsonStringValues(value: unknown, currentPath?: string): JsonStringEntry[];
