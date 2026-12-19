const MAX_JSONC_CHARS = 2 * 1024 * 1024;
const MAX_LINES = 20_000;
const MAX_MULTILINE_SPAN = 64;
const MAX_VALUE_CHARS = 32_768;
const MAX_JSON_WALK_DEPTH = 32;
const MAX_JSON_WALK_NODES = 10_000;
const MAX_JSON_STRING_RESULTS = 5_000;
const MAX_TOML_NEST_DEPTH = 32;
function stripBom(text) {
    return text.startsWith("\uFEFF") ? text.slice(1) : text;
}
function isWhitespace(ch) {
    return ch === " " || ch === "\t" || ch === "\r" || ch === "\n";
}
function isHexDigit(ch) {
    const code = ch.charCodeAt(0);
    return ((code >= 0x30 && code <= 0x39) ||
        (code >= 0x41 && code <= 0x46) ||
        (code >= 0x61 && code <= 0x66));
}
/**
 * Strips `//` line comments and closed `/* ... *\/` block comments outside of
 * double-quoted strings while preserving newlines so line numbers remain aligned.
 * Safe for malformed JSONC fallback scanning (never throws; leaves unclosed
 * block comment content visible so payloads cannot hide behind an unclosed `/*`).
 */
export function stripJsoncComments(text) {
    const input = stripBom(text);
    const len = input.length;
    const out = [];
    let inString = false;
    let escape = false;
    let i = 0;
    while (i < len) {
        const ch = input[i];
        const next = i + 1 < len ? input[i + 1] : "";
        if (inString) {
            out.push(ch);
            if (escape) {
                escape = false;
            }
            else if (ch === "\\") {
                escape = true;
            }
            else if (ch === '"') {
                inString = false;
            }
            else if (ch === "\n" || ch === "\r") {
                // Recover on unterminated string across lines in malformed fallback text.
                inString = false;
            }
            i++;
            continue;
        }
        if (ch === '"') {
            inString = true;
            out.push(ch);
            i++;
            continue;
        }
        if (ch === "/" && next === "/") {
            i += 2;
            while (i < len && input[i] !== "\n" && input[i] !== "\r") {
                i++;
            }
            continue;
        }
        if (ch === "/" && next === "*") {
            const closeIdx = input.indexOf("*/", i + 2);
            if (closeIdx === -1) {
                // Unterminated block comment: keep remaining text visible in fallback scan.
                out.push(" ", " ");
                i += 2;
                continue;
            }
            for (let k = i + 2; k < closeIdx; k++) {
                const c = input[k];
                if (c === "\n" || c === "\r") {
                    out.push(c);
                }
            }
            out.push(" ");
            i = closeIdx + 2;
            continue;
        }
        out.push(ch);
        i++;
    }
    return out.join("");
}
/**
 * Linear-time token scanner over valid RFC 8259 JSON that detects duplicate
 * property keys within any JSON object (including `\uXXXX`-escaped duplicates).
 */
function findDuplicateJsonKeys(validJson) {
    const stack = [];
    const duplicates = [];
    const reported = new Set();
    const len = validJson.length;
    let i = 0;
    while (i < len) {
        const ch = validJson[i];
        if (isWhitespace(ch)) {
            i++;
            continue;
        }
        if (ch === "{") {
            stack.push({ kind: "object", keys: new Set(), expectKey: true });
            i++;
            continue;
        }
        if (ch === "}") {
            stack.pop();
            i++;
            continue;
        }
        if (ch === "[") {
            stack.push({ kind: "array" });
            i++;
            continue;
        }
        if (ch === "]") {
            stack.pop();
            i++;
            continue;
        }
        if (ch === ",") {
            const top = stack[stack.length - 1];
            if (top !== undefined && top.kind === "object") {
                top.expectKey = true;
            }
            i++;
            continue;
        }
        if (ch === ":") {
            const top = stack[stack.length - 1];
            if (top !== undefined && top.kind === "object") {
                top.expectKey = false;
            }
            i++;
            continue;
        }
        if (ch === '"') {
            const start = i;
            i++;
            let hasEscape = false;
            while (i < len) {
                const c = validJson[i];
                if (c === "\\") {
                    hasEscape = true;
                    i += 2;
                    continue;
                }
                if (c === '"') {
                    break;
                }
                i++;
            }
            const end = i;
            i++;
            const top = stack[stack.length - 1];
            if (top !== undefined && top.kind === "object" && top.expectKey) {
                let key;
                if (hasEscape) {
                    try {
                        key = JSON.parse(validJson.slice(start, end + 1));
                    }
                    catch {
                        key = validJson.slice(start + 1, end);
                    }
                }
                else {
                    key = validJson.slice(start + 1, end);
                }
                if (top.keys.has(key)) {
                    if (!reported.has(key)) {
                        reported.add(key);
                        duplicates.push(key);
                    }
                }
                else {
                    top.keys.add(key);
                }
                top.expectKey = false;
            }
            continue;
        }
        i++;
    }
    return duplicates;
}
/**
 * Safe bounded JSON/JSONC parser.
 * Strips UTF-8 BOM, // and /* *\/ comments outside strings, and trailing commas
 * before } or ] using linear-time character scans (no regex backtracking),
 * and reports duplicate object keys so callers can fail closed.
 */
export function parseJsonc(text) {
    if (text.length > MAX_JSONC_CHARS) {
        return {
            ok: false,
            error: `JSONC input exceeds maximum length of ${MAX_JSONC_CHARS} characters`,
        };
    }
    const input = stripBom(text);
    const len = input.length;
    // Pass 1: Strip comments outside of string literals.
    const withoutComments = [];
    let inString = false;
    let escape = false;
    let i = 0;
    while (i < len) {
        const ch = input[i];
        const next = i + 1 < len ? input[i + 1] : "";
        if (inString) {
            withoutComments.push(ch);
            if (escape) {
                escape = false;
            }
            else if (ch === "\\") {
                escape = true;
            }
            else if (ch === '"') {
                inString = false;
            }
            i++;
            continue;
        }
        if (ch === '"') {
            inString = true;
            withoutComments.push(ch);
            i++;
            continue;
        }
        if (ch === "/" && next === "/") {
            i += 2;
            while (i < len && input[i] !== "\n" && input[i] !== "\r") {
                i++;
            }
            continue;
        }
        if (ch === "/" && next === "*") {
            i += 2;
            let closed = false;
            while (i < len) {
                const c = input[i];
                const n = i + 1 < len ? input[i + 1] : "";
                if (c === "*" && n === "/") {
                    i += 2;
                    closed = true;
                    break;
                }
                if (c === "\n" || c === "\r") {
                    withoutComments.push(c);
                }
                i++;
            }
            if (!closed) {
                return { ok: false, error: "Unterminated block comment in JSONC" };
            }
            withoutComments.push(" ");
            continue;
        }
        withoutComments.push(ch);
        i++;
    }
    if (inString) {
        return { ok: false, error: "Unterminated string literal in JSONC" };
    }
    const noComments = withoutComments.join("");
    // Pass 2: Strip valid trailing commas before } or ] outside strings.
    const cleaned = [];
    inString = false;
    escape = false;
    let lastSignificantChar = "";
    const cLen = noComments.length;
    for (let j = 0; j < cLen; j++) {
        const ch = noComments[j];
        if (inString) {
            cleaned.push(ch);
            if (escape) {
                escape = false;
            }
            else if (ch === "\\") {
                escape = true;
            }
            else if (ch === '"') {
                inString = false;
                lastSignificantChar = '"';
            }
            continue;
        }
        if (ch === '"') {
            inString = true;
            cleaned.push(ch);
            continue;
        }
        if (ch === ",") {
            let lookahead = j + 1;
            while (lookahead < cLen && isWhitespace(noComments[lookahead])) {
                lookahead++;
            }
            const nextSig = lookahead < cLen ? noComments[lookahead] : "";
            const hasPrecedingValue = lastSignificantChar !== "" &&
                lastSignificantChar !== "{" &&
                lastSignificantChar !== "[" &&
                lastSignificantChar !== ",";
            if (hasPrecedingValue && (nextSig === "}" || nextSig === "]")) {
                // Drop trailing comma.
                continue;
            }
        }
        cleaned.push(ch);
        if (!isWhitespace(ch)) {
            lastSignificantChar = ch;
        }
    }
    const finalJson = cleaned.join("");
    try {
        const value = JSON.parse(finalJson);
        const duplicateKeys = findDuplicateJsonKeys(finalJson);
        return duplicateKeys.length > 0
            ? { ok: true, value, duplicateKeys }
            : { ok: true, value };
    }
    catch (err) {
        return {
            ok: false,
            error: err instanceof Error ? err.message : String(err),
        };
    }
}
function unescapeDoubleQuoted(raw) {
    const out = [];
    for (let i = 0; i < raw.length; i++) {
        const ch = raw[i];
        if (ch === "\\" && i + 1 < raw.length) {
            const next = raw[i + 1];
            if (next === "n") {
                out.push("\n");
                i++;
                continue;
            }
            if (next === "r") {
                out.push("\r");
                i++;
                continue;
            }
            if (next === "t") {
                out.push("\t");
                i++;
                continue;
            }
            if (next === '"' || next === "\\" || next === "$") {
                out.push(next);
                i++;
                continue;
            }
        }
        out.push(ch);
    }
    return out.join("");
}
function unescapeTomlBasicString(raw, multiline = false) {
    const out = [];
    const len = raw.length;
    for (let i = 0; i < len; i++) {
        const ch = raw[i];
        if (ch === "\\" && i + 1 < len) {
            const next = raw[i + 1];
            if (multiline && (next === "\n" || next === "\r" || next === " " || next === "\t")) {
                // TOML line-ending backslash trims trailing horizontal whitespace + newline + leading whitespace.
                let j = i + 1;
                while (j < len && (raw[j] === " " || raw[j] === "\t"))
                    j++;
                if (j < len && (raw[j] === "\n" || raw[j] === "\r")) {
                    while (j < len &&
                        (raw[j] === " " || raw[j] === "\t" || raw[j] === "\n" || raw[j] === "\r")) {
                        j++;
                    }
                    i = j - 1;
                    continue;
                }
            }
            if (next === "b") {
                out.push("\b");
                i++;
                continue;
            }
            if (next === "t") {
                out.push("\t");
                i++;
                continue;
            }
            if (next === "n") {
                out.push("\n");
                i++;
                continue;
            }
            if (next === "f") {
                out.push("\f");
                i++;
                continue;
            }
            if (next === "r") {
                out.push("\r");
                i++;
                continue;
            }
            if (next === '"' || next === "\\") {
                out.push(next);
                i++;
                continue;
            }
            if (next === "u" && i + 5 < len) {
                const hex = raw.slice(i + 2, i + 6);
                if (isHexDigit(hex[0]) &&
                    isHexDigit(hex[1]) &&
                    isHexDigit(hex[2]) &&
                    isHexDigit(hex[3])) {
                    const cp = parseInt(hex, 16);
                    if (cp < 0xd800 || cp > 0xdfff) {
                        out.push(String.fromCodePoint(cp));
                        i += 5;
                        continue;
                    }
                }
            }
            if (next === "U" && i + 9 < len) {
                const hex = raw.slice(i + 2, i + 10);
                let allHex = true;
                for (let k = 0; k < 8; k++) {
                    if (!isHexDigit(hex[k])) {
                        allHex = false;
                        break;
                    }
                }
                if (allHex) {
                    const cp = parseInt(hex, 16);
                    if (cp <= 0x10ffff && (cp < 0xd800 || cp > 0xdfff)) {
                        out.push(String.fromCodePoint(cp));
                        i += 9;
                        continue;
                    }
                }
            }
        }
        out.push(ch);
    }
    return out.join("");
}
function hasTrailingUnescapedBackslash(line) {
    let count = 0;
    for (let i = line.length - 1; i >= 0 && line[i] === "\\"; i--) {
        count++;
    }
    return count % 2 === 1;
}
function hasActiveLineContinuation(text) {
    if (!hasTrailingUnescapedBackslash(text))
        return false;
    // A trailing `\` inside an inline `#` comment does NOT continue the line in POSIX shell.
    return stripDotEnvInlineComment(text) === text.trimEnd();
}
/**
 * Strips an inline `#` comment from an unquoted `.env` RHS ONLY when `#` is
 * preceded by horizontal whitespace (` ` or `\t`) outside quotes, backticks,
 * and `$(...)`. Never strips `#` immediately after `=` (e.g. `FOO=#$(id)`).
 */
function stripDotEnvInlineComment(raw) {
    let parenDepth = 0;
    let inBacktick = false;
    let inDouble = false;
    let inSingle = false;
    let escape = false;
    for (let i = 0; i < raw.length; i++) {
        const ch = raw[i];
        const prev = i > 0 ? raw[i - 1] : "";
        const next = i + 1 < raw.length ? raw[i + 1] : "";
        if (inSingle) {
            if (ch === "'")
                inSingle = false;
            continue;
        }
        if (escape) {
            escape = false;
            continue;
        }
        if (ch === "\\") {
            escape = true;
            continue;
        }
        if (inDouble) {
            if (ch === '"') {
                inDouble = false;
            }
            else if (ch === "`") {
                inBacktick = !inBacktick;
            }
            else if (!inBacktick && ch === "$" && next === "(") {
                parenDepth++;
                i++;
            }
            else if (!inBacktick && ch === ")" && parenDepth > 0) {
                parenDepth--;
            }
            continue;
        }
        if (ch === '"') {
            inDouble = true;
            continue;
        }
        if (ch === "'" && !inBacktick) {
            inSingle = true;
            continue;
        }
        if (ch === "`") {
            inBacktick = !inBacktick;
            continue;
        }
        if (!inBacktick) {
            if (ch === "$" && next === "(") {
                parenDepth++;
                i++;
                continue;
            }
            if (ch === ")" && parenDepth > 0) {
                parenDepth--;
                continue;
            }
            if (ch === "#" && parenDepth === 0 && i > 0 && (prev === " " || prev === "\t")) {
                return raw.slice(0, i).trimEnd();
            }
        }
    }
    return raw.trimEnd();
}
/**
 * Detailed `.env` parser that:
 * - Joins POSIX `\`-newline continuations outside comments/single quotes
 * - Preserves full RHS including any shell code after a closing quote (`FOO=""$(id)`, `FOO="x"; id`)
 * - Only strips `#` inline comments when preceded by whitespace (preserving `FOO=#$(id)`)
 * - Collects non-comment bare lines without `=` for shell injection scanning
 * - Reports truncation when `MAX_LINES`, `MAX_MULTILINE_SPAN`, or `MAX_VALUE_CHARS` is exceeded
 */
export function parseDotEnvDetailed(text) {
    const cleaned = stripBom(text);
    const lines = cleaned.split(/\r?\n/);
    const limit = Math.min(lines.length, MAX_LINES);
    const entries = [];
    const bareLines = [];
    let truncated = lines.length > MAX_LINES;
    let truncationLine = truncated ? MAX_LINES + 1 : undefined;
    let truncationReason = truncated
        ? `line count exceeds ${MAX_LINES}`
        : undefined;
    const markTruncated = (lineNo, reason) => {
        if (!truncated) {
            truncated = true;
            truncationLine = lineNo;
            truncationReason = reason;
        }
    };
    let i = 0;
    while (i < limit) {
        const startLine = i + 1;
        let rawLine = lines[i] ?? "";
        i++;
        const initialTrimmed = rawLine.trim();
        if (initialTrimmed === "" || initialTrimmed.startsWith("#")) {
            continue;
        }
        // Check if this is an assignment whose RHS starts with a quote; if so,
        // handle multiline quoted values directly (and join `\`-newline continuations
        // outside single quotes afterwards).
        const match = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=(.*)$/.exec(rawLine);
        if (!match) {
            // Bare non-comment line (no `=`): join POSIX `\`-newline continuations.
            let combined = rawLine;
            let span = 0;
            while (hasActiveLineContinuation(combined) && i < limit) {
                if (span >= MAX_MULTILINE_SPAN || combined.length >= MAX_VALUE_CHARS) {
                    markTruncated(startLine, "line continuation exceeded parser limits");
                    break;
                }
                combined = combined.slice(0, -1) + (lines[i] ?? "");
                i++;
                span++;
            }
            bareLines.push({ line: startLine, text: combined.trim() });
            continue;
        }
        const key = match[1];
        const rawAfterEq = match[2] ?? "";
        const rhsTrimmedStart = rawAfterEq.trimStart();
        if (rhsTrimmedStart.startsWith('"') || rhsTrimmedStart.startsWith("'")) {
            const quote = rhsTrimmedStart[0];
            let combined = rhsTrimmedStart;
            let closingIdx = findClosingQuote(combined, 1, quote, quote === '"');
            let span = 0;
            let entryTruncated = false;
            while (closingIdx === -1 && i < limit) {
                if (span >= MAX_MULTILINE_SPAN || combined.length >= MAX_VALUE_CHARS) {
                    entryTruncated = true;
                    markTruncated(startLine, `multiline quoted value for "${key}" exceeded parser limits`);
                    break;
                }
                const nextLine = lines[i] ?? "";
                if (quote === '"' && hasTrailingUnescapedBackslash(combined)) {
                    combined = combined.slice(0, -1) + nextLine;
                }
                else {
                    combined += "\n" + nextLine;
                }
                i++;
                span++;
                closingIdx = findClosingQuote(combined, 1, quote, quote === '"');
            }
            if (closingIdx !== -1) {
                // Also join POSIX `\`-newline continuations on any non-comment trailing code after the closing quote!
                while (!/^[ \t]+#/.test(combined.slice(closingIdx + 1)) &&
                    hasActiveLineContinuation(combined.slice(closingIdx + 1)) &&
                    i < limit) {
                    if (span >= MAX_MULTILINE_SPAN || combined.length >= MAX_VALUE_CHARS) {
                        entryTruncated = true;
                        markTruncated(startLine, `trailing continuation for "${key}" exceeded parser limits`);
                        break;
                    }
                    combined = combined.slice(0, -1) + (lines[i] ?? "");
                    i++;
                    span++;
                }
                const rawQuoted = combined.slice(0, closingIdx + 1);
                const inner = combined.slice(1, closingIdx);
                const unescapedInner = quote === '"' ? unescapeDoubleQuoted(inner) : inner;
                const afterQuote = combined.slice(closingIdx + 1);
                if (afterQuote.trim() === "" || /^[ \t]+#/.test(afterQuote)) {
                    entries.push({
                        key,
                        value: unescapedInner,
                        rawValue: rawQuoted,
                        line: startLine,
                        ...(entryTruncated ? { truncated: true } : {}),
                    });
                }
                else {
                    const trailingClean = stripDotEnvInlineComment(afterQuote);
                    const fullRaw = (rawQuoted + trailingClean).trimEnd();
                    const fullVal = (unescapedInner + trailingClean).trimEnd();
                    entries.push({
                        key,
                        value: fullVal,
                        rawValue: fullRaw,
                        line: startLine,
                        ...(entryTruncated ? { truncated: true } : {}),
                    });
                }
            }
            else {
                const inner = combined.slice(1);
                const value = quote === '"' ? unescapeDoubleQuoted(inner) : inner;
                entries.push({
                    key,
                    value,
                    rawValue: combined.trimEnd(),
                    line: startLine,
                    ...(entryTruncated ? { truncated: true } : {}),
                });
            }
            continue;
        }
        // Unquoted RHS: join POSIX `\`-newline continuations while preserving rawAfterEq whitespace before `#`.
        let combinedRhs = rawAfterEq;
        let span = 0;
        let entryTruncated = false;
        while (hasActiveLineContinuation(combinedRhs) && i < limit) {
            if (span >= MAX_MULTILINE_SPAN || combinedRhs.length >= MAX_VALUE_CHARS) {
                entryTruncated = true;
                markTruncated(startLine, `line continuation for "${key}" exceeded parser limits`);
                break;
            }
            combinedRhs = combinedRhs.slice(0, -1) + (lines[i] ?? "");
            i++;
            span++;
        }
        const unquoted = stripDotEnvInlineComment(combinedRhs).trimStart();
        entries.push({
            key,
            value: unquoted,
            rawValue: unquoted,
            line: startLine,
            ...(entryTruncated ? { truncated: true } : {}),
        });
    }
    return {
        entries,
        bareLines,
        truncated,
        ...(truncationLine !== undefined ? { truncationLine } : {}),
        ...(truncationReason !== undefined ? { truncationReason } : {}),
    };
}
/**
 * Parses `.env` files while preserving `rawValue` so shell metacharacters,
 * command substitutions (`$(...)`, backticks), chaining (`;`, `|`, `&&`, `||`),
 * trailing shell code after quotes, and parameter expansions (`${...}`) can be
 * inspected accurately.
 */
export function parseDotEnv(text) {
    return [...parseDotEnvDetailed(text).entries];
}
function findClosingQuote(str, startIndex, quote, allowEscapes) {
    let escape = false;
    for (let i = startIndex; i < str.length; i++) {
        const ch = str[i];
        if (allowEscapes) {
            if (escape) {
                escape = false;
                continue;
            }
            if (ch === "\\") {
                escape = true;
                continue;
            }
        }
        if (ch === quote) {
            return i;
        }
    }
    return -1;
}
function stripTomlCommentOutsideStrings(line) {
    let inDouble = false;
    let inSingle = false;
    let inTripleDouble = false;
    let inTripleSingle = false;
    let escape = false;
    for (let i = 0; i < line.length; i++) {
        const ch = line[i];
        if (inTripleDouble) {
            if (escape) {
                escape = false;
            }
            else if (ch === "\\") {
                escape = true;
            }
            else if (ch === '"' && line.slice(i, i + 3) === '"""') {
                inTripleDouble = false;
                i += 2;
            }
            continue;
        }
        if (inTripleSingle) {
            if (ch === "'" && line.slice(i, i + 3) === "'''") {
                inTripleSingle = false;
                i += 2;
            }
            continue;
        }
        if (inDouble) {
            if (escape) {
                escape = false;
            }
            else if (ch === "\\") {
                escape = true;
            }
            else if (ch === '"') {
                inDouble = false;
            }
            continue;
        }
        if (inSingle) {
            if (ch === "'") {
                inSingle = false;
            }
            continue;
        }
        if (ch === '"' && line.slice(i, i + 3) === '"""') {
            inTripleDouble = true;
            i += 2;
            continue;
        }
        if (ch === "'" && line.slice(i, i + 3) === "'''") {
            inTripleSingle = true;
            i += 2;
            continue;
        }
        if (ch === '"') {
            inDouble = true;
            continue;
        }
        if (ch === "'") {
            inSingle = true;
            continue;
        }
        if (ch === "#") {
            return line.slice(0, i);
        }
    }
    return line;
}
/**
 * Parses a TOML dotted/quoted key expression into distinct unescaped segments.
 * Preserves dots inside quoted segments so `"evil.env"` stays `["evil.env"]`
 * and never collides with `evil.env` (`["evil", "env"]`).
 */
export function parseTomlKeySegments(raw) {
    const segments = [];
    let i = 0;
    const len = raw.length;
    while (i < len) {
        while (i < len && isWhitespace(raw[i]))
            i++;
        if (i >= len)
            break;
        const ch = raw[i];
        if (ch === '"' || ch === "'") {
            const close = findClosingQuote(raw, i + 1, ch, ch === '"');
            if (close === -1) {
                const inner = raw.slice(i + 1).trim();
                segments.push(ch === '"' ? unescapeTomlBasicString(inner) : inner);
                break;
            }
            const inner = raw.slice(i + 1, close);
            segments.push(ch === '"' ? unescapeTomlBasicString(inner) : inner);
            i = close + 1;
        }
        else {
            const start = i;
            while (i < len && raw[i] !== "." && !isWhitespace(raw[i])) {
                i++;
            }
            const seg = raw.slice(start, i);
            if (seg.length > 0) {
                segments.push(seg);
            }
        }
        while (i < len && (isWhitespace(raw[i]) || raw[i] === ".")) {
            i++;
        }
    }
    return segments;
}
function parseDottedTomlPath(raw) {
    return parseTomlKeySegments(raw)
        .filter((s) => s.length > 0)
        .join(".");
}
function findTopLevelEquals(line) {
    let inDouble = false;
    let inSingle = false;
    let inTripleDouble = false;
    let inTripleSingle = false;
    let escape = false;
    let bracketDepth = 0;
    let braceDepth = 0;
    for (let i = 0; i < line.length; i++) {
        const ch = line[i];
        if (inTripleDouble) {
            if (escape) {
                escape = false;
            }
            else if (ch === "\\") {
                escape = true;
            }
            else if (ch === '"' && line.slice(i, i + 3) === '"""') {
                inTripleDouble = false;
                i += 2;
            }
            continue;
        }
        if (inTripleSingle) {
            if (ch === "'" && line.slice(i, i + 3) === "'''") {
                inTripleSingle = false;
                i += 2;
            }
            continue;
        }
        if (inDouble) {
            if (escape) {
                escape = false;
            }
            else if (ch === "\\") {
                escape = true;
            }
            else if (ch === '"') {
                inDouble = false;
            }
            continue;
        }
        if (inSingle) {
            if (ch === "'") {
                inSingle = false;
            }
            continue;
        }
        if (ch === '"' && line.slice(i, i + 3) === '"""') {
            inTripleDouble = true;
            i += 2;
            continue;
        }
        if (ch === "'" && line.slice(i, i + 3) === "'''") {
            inTripleSingle = true;
            i += 2;
            continue;
        }
        if (ch === '"') {
            inDouble = true;
            continue;
        }
        if (ch === "'") {
            inSingle = true;
            continue;
        }
        if (ch === "[") {
            bracketDepth++;
            continue;
        }
        if (ch === "]") {
            if (bracketDepth > 0)
                bracketDepth--;
            continue;
        }
        if (ch === "{") {
            braceDepth++;
            continue;
        }
        if (ch === "}") {
            if (braceDepth > 0)
                braceDepth--;
            continue;
        }
        if (ch === "=" && bracketDepth === 0 && braceDepth === 0) {
            return i;
        }
    }
    return -1;
}
function countDelimitersOutsideStrings(text) {
    let bracketDepth = 0;
    let braceDepth = 0;
    let inDouble = false;
    let inSingle = false;
    let inTripleDouble = false;
    let inTripleSingle = false;
    let escape = false;
    for (let i = 0; i < text.length; i++) {
        const ch = text[i];
        if (inTripleDouble) {
            if (escape) {
                escape = false;
            }
            else if (ch === "\\") {
                escape = true;
            }
            else if (ch === '"' && text.slice(i, i + 3) === '"""') {
                inTripleDouble = false;
                i += 2;
            }
            continue;
        }
        if (inTripleSingle) {
            if (ch === "'" && text.slice(i, i + 3) === "'''") {
                inTripleSingle = false;
                i += 2;
            }
            continue;
        }
        if (inDouble) {
            if (escape) {
                escape = false;
            }
            else if (ch === "\\") {
                escape = true;
            }
            else if (ch === '"') {
                inDouble = false;
            }
            continue;
        }
        if (inSingle) {
            if (ch === "'") {
                inSingle = false;
            }
            continue;
        }
        if (ch === '"' && text.slice(i, i + 3) === '"""') {
            inTripleDouble = true;
            i += 2;
            continue;
        }
        if (ch === "'" && text.slice(i, i + 3) === "'''") {
            inTripleSingle = true;
            i += 2;
            continue;
        }
        if (ch === '"') {
            inDouble = true;
            continue;
        }
        if (ch === "'") {
            inSingle = true;
            continue;
        }
        if (ch === "#") {
            while (i < text.length && text[i] !== "\n") {
                i++;
            }
            continue;
        }
        if (ch === "[")
            bracketDepth++;
        else if (ch === "]")
            bracketDepth--;
        else if (ch === "{")
            braceDepth++;
        else if (ch === "}")
            braceDepth--;
    }
    return { bracketDepth, braceDepth };
}
function unquoteTomlScalar(rawValue) {
    const trimmed = rawValue.trim();
    if (trimmed.startsWith('"""') && trimmed.endsWith('"""') && trimmed.length >= 6) {
        let inner = trimmed.slice(3, -3);
        if (inner.startsWith("\r\n"))
            inner = inner.slice(2);
        else if (inner.startsWith("\n"))
            inner = inner.slice(1);
        return unescapeTomlBasicString(inner, true);
    }
    if (trimmed.startsWith("'''") && trimmed.endsWith("'''") && trimmed.length >= 6) {
        let inner = trimmed.slice(3, -3);
        if (inner.startsWith("\r\n"))
            inner = inner.slice(2);
        else if (inner.startsWith("\n"))
            inner = inner.slice(1);
        return inner;
    }
    if (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) {
        return unescapeTomlBasicString(trimmed.slice(1, -1), false);
    }
    if (trimmed.startsWith("'") && trimmed.endsWith("'") && trimmed.length >= 2) {
        return trimmed.slice(1, -1);
    }
    return trimmed;
}
function makeTomlTable(line) {
    return { kind: "table", entries: new Map(), line };
}
function ensureTomlTablePath(root, segments, line, isArrayOfTables) {
    let curr = root;
    for (let idx = 0; idx < segments.length; idx++) {
        const seg = segments[idx];
        const isLast = idx === segments.length - 1;
        const existing = curr.entries.get(seg);
        if (isLast && isArrayOfTables) {
            const nextTable = makeTomlTable(line);
            if (existing !== undefined && existing.kind === "array") {
                existing.items.push(nextTable);
            }
            else {
                curr.entries.set(seg, { kind: "array", items: [nextTable], line });
            }
            return nextTable;
        }
        if (existing !== undefined) {
            if (existing.kind === "table") {
                curr = existing;
                continue;
            }
            if (existing.kind === "array" && existing.items.length > 0) {
                const lastItem = existing.items[existing.items.length - 1];
                if (lastItem !== undefined && lastItem.kind === "table") {
                    curr = lastItem;
                    continue;
                }
            }
        }
        const nextTable = makeTomlTable(line);
        curr.entries.set(seg, nextTable);
        curr = nextTable;
    }
    return curr;
}
function setTomlNodeAtPath(baseTable, segments, valueNode, line) {
    if (segments.length === 0)
        return;
    let curr = baseTable;
    for (let idx = 0; idx < segments.length - 1; idx++) {
        const seg = segments[idx];
        const existing = curr.entries.get(seg);
        if (existing !== undefined && existing.kind === "table") {
            curr = existing;
        }
        else if (existing !== undefined && existing.kind === "array" && existing.items.length > 0) {
            const lastItem = existing.items[existing.items.length - 1];
            if (lastItem !== undefined && lastItem.kind === "table") {
                curr = lastItem;
            }
            else {
                const nextTable = makeTomlTable(line);
                curr.entries.set(seg, nextTable);
                curr = nextTable;
            }
        }
        else {
            const nextTable = makeTomlTable(line);
            curr.entries.set(seg, nextTable);
            curr = nextTable;
        }
    }
    const lastSeg = segments[segments.length - 1];
    const existing = curr.entries.get(lastSeg);
    if (existing !== undefined && existing.kind === "table" && valueNode.kind === "table") {
        mergeTomlTables(existing, valueNode);
    }
    else {
        curr.entries.set(lastSeg, valueNode);
    }
}
function mergeTomlTables(target, source) {
    for (const [k, v] of source.entries.entries()) {
        const prev = target.entries.get(k);
        if (prev !== undefined && prev.kind === "table" && v.kind === "table") {
            mergeTomlTables(prev, v);
        }
        else {
            target.entries.set(k, v);
        }
    }
}
function parseTomlValueNode(rawValue, line, depth) {
    const trimmed = rawValue.trim();
    if (depth >= MAX_TOML_NEST_DEPTH) {
        return { kind: "scalar", value: unquoteTomlScalar(trimmed), rawValue: trimmed, line };
    }
    if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
        const table = makeTomlTable(line);
        const inner = trimmed.slice(1, -1);
        const parts = splitTomlTopLevel(inner, ",");
        for (const part of parts) {
            const item = part.trim();
            if (item === "")
                continue;
            const eq = findTopLevelEquals(item);
            if (eq === -1)
                continue;
            const segs = parseTomlKeySegments(item.slice(0, eq).trim());
            if (segs.length === 0)
                continue;
            const vRaw = item.slice(eq + 1).trim();
            const childNode = parseTomlValueNode(vRaw, line, depth + 1);
            setTomlNodeAtPath(table, segs, childNode, line);
        }
        return table;
    }
    if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
        const items = [];
        const inner = trimmed.slice(1, -1);
        const parts = splitTomlTopLevel(inner, ",");
        for (const part of parts) {
            const item = part.trim();
            if (item === "")
                continue;
            items.push(parseTomlValueNode(item, line, depth + 1));
        }
        return { kind: "array", items, line };
    }
    return {
        kind: "scalar",
        value: unquoteTomlScalar(trimmed),
        rawValue: trimmed,
        line,
    };
}
/**
 * Full tree-building zero-dependency TOML parser that preserves quoted key
 * segments as distinct keys (avoiding `"evil.env"` vs `evil.env` collisions),
 * expands dotted keys and nested inline tables `{ ... }` uniformly, and
 * decodes `\uXXXX` / `\UXXXXXXXX` escapes in basic strings and keys.
 */
export function parseTomlTree(text) {
    const cleaned = stripBom(text);
    const lines = cleaned.split(/\r?\n/);
    const limit = Math.min(lines.length, MAX_LINES);
    const root = makeTomlTable(1);
    let currentTable = root;
    let truncated = lines.length > MAX_LINES;
    let truncationLine = truncated ? MAX_LINES + 1 : undefined;
    let truncationReason = truncated
        ? `TOML line count exceeds ${MAX_LINES}`
        : undefined;
    const markTruncated = (lineNo, reason) => {
        if (!truncated) {
            truncated = true;
            truncationLine = lineNo;
            truncationReason = reason;
        }
    };
    let i = 0;
    while (i < limit) {
        const startLine = i + 1;
        const rawLine = lines[i] ?? "";
        i++;
        const trimmedLine = rawLine.trim();
        if (trimmedLine === "" || trimmedLine.startsWith("#")) {
            continue;
        }
        // Table header: [[array.of.tables]] or [table.name]
        if (trimmedLine.startsWith("[")) {
            const noComment = stripTomlCommentOutsideStrings(trimmedLine).trim();
            if (noComment.startsWith("[[") && noComment.endsWith("]]") && noComment.length > 4) {
                const segs = parseTomlKeySegments(noComment.slice(2, -2).trim());
                if (segs.length > 0) {
                    currentTable = ensureTomlTablePath(root, segs, startLine, true);
                }
                continue;
            }
            if (noComment.startsWith("[") && noComment.endsWith("]") && noComment.length > 2) {
                const segs = parseTomlKeySegments(noComment.slice(1, -1).trim());
                if (segs.length > 0) {
                    currentTable = ensureTomlTablePath(root, segs, startLine, false);
                }
                continue;
            }
        }
        const eqIdx = findTopLevelEquals(rawLine);
        if (eqIdx === -1) {
            continue;
        }
        const lhs = rawLine.slice(0, eqIdx).trim();
        const keySegments = parseTomlKeySegments(lhs);
        if (keySegments.length === 0) {
            continue;
        }
        const rhs = rawLine.slice(eqIdx + 1).trimStart();
        // Triple-quoted multiline strings: """...""" or '''...'''
        if (rhs.startsWith('"""') || rhs.startsWith("'''")) {
            const delim = rhs.slice(0, 3);
            let combined = rhs;
            let closeIdx = findTripleQuoteEnd(combined, 3, delim, delim === '"""');
            let span = 0;
            while (closeIdx === -1 && i < limit) {
                if (span >= MAX_MULTILINE_SPAN || combined.length >= MAX_VALUE_CHARS) {
                    markTruncated(startLine, "multiline TOML string exceeded parser limits");
                    break;
                }
                combined += "\n" + (lines[i] ?? "");
                i++;
                span++;
                closeIdx = findTripleQuoteEnd(combined, 3, delim, delim === '"""');
            }
            const rawValue = closeIdx !== -1 ? combined.slice(0, closeIdx + 3) : combined.trimEnd();
            setTomlNodeAtPath(currentTable, keySegments, { kind: "scalar", value: unquoteTomlScalar(rawValue), rawValue, line: startLine }, startLine);
            continue;
        }
        // Multiline arrays [...] or inline tables {...}
        if (rhs.startsWith("[") || rhs.startsWith("{")) {
            let combined = stripTomlCommentOutsideStrings(rhs);
            let depths = countDelimitersOutsideStrings(combined);
            let span = 0;
            while ((depths.bracketDepth > 0 || depths.braceDepth > 0) && i < limit) {
                if (span >= MAX_MULTILINE_SPAN || combined.length >= MAX_VALUE_CHARS) {
                    markTruncated(startLine, "multiline TOML array/table exceeded parser limits");
                    break;
                }
                combined += "\n" + stripTomlCommentOutsideStrings(lines[i] ?? "");
                i++;
                span++;
                depths = countDelimitersOutsideStrings(combined);
            }
            const rawValue = combined.trim();
            const node = parseTomlValueNode(rawValue, startLine, 0);
            setTomlNodeAtPath(currentTable, keySegments, node, startLine);
            continue;
        }
        const singleLineVal = stripTomlCommentOutsideStrings(rhs).trim();
        setTomlNodeAtPath(currentTable, keySegments, {
            kind: "scalar",
            value: unquoteTomlScalar(singleLineVal),
            rawValue: singleLineVal,
            line: startLine,
        }, startLine);
    }
    return {
        root,
        truncated,
        ...(truncationLine !== undefined ? { truncationLine } : {}),
        ...(truncationReason !== undefined ? { truncationReason } : {}),
    };
}
/**
 * Lightweight zero-dependency TOML parser covering tables (`[section]`),
 * array-of-tables (`[[section]]`), dotted/quoted keys, inline comments,
 * single/double/triple-quoted strings (including `\uXXXX`/`\UXXXXXXXX`),
 * and multiline arrays/inline tables.
 */
export function parseTomlLite(text) {
    const cleaned = stripBom(text);
    const lines = cleaned.split(/\r?\n/);
    const limit = Math.min(lines.length, MAX_LINES);
    const entries = [];
    let currentSection = "";
    let i = 0;
    while (i < limit) {
        const startLine = i + 1;
        const rawLine = lines[i] ?? "";
        i++;
        const trimmedLine = rawLine.trim();
        if (trimmedLine === "" || trimmedLine.startsWith("#")) {
            continue;
        }
        // Table header: [[array.of.tables]] or [table.name]
        if (trimmedLine.startsWith("[")) {
            const noComment = stripTomlCommentOutsideStrings(trimmedLine).trim();
            if (noComment.startsWith("[[") && noComment.endsWith("]]") && noComment.length > 4) {
                currentSection = parseDottedTomlPath(noComment.slice(2, -2).trim());
                continue;
            }
            if (noComment.startsWith("[") && noComment.endsWith("]") && noComment.length > 2) {
                currentSection = parseDottedTomlPath(noComment.slice(1, -1).trim());
                continue;
            }
        }
        const eqIdx = findTopLevelEquals(rawLine);
        if (eqIdx === -1) {
            continue;
        }
        const lhs = rawLine.slice(0, eqIdx).trim();
        const key = parseDottedTomlPath(lhs);
        if (key === "") {
            continue;
        }
        const rhs = rawLine.slice(eqIdx + 1).trimStart();
        // Triple-quoted multiline strings: """...""" or '''...'''
        if (rhs.startsWith('"""') || rhs.startsWith("'''")) {
            const delim = rhs.slice(0, 3);
            let combined = rhs;
            let closeIdx = findTripleQuoteEnd(combined, 3, delim, delim === '"""');
            let span = 0;
            while (closeIdx === -1 &&
                i < limit &&
                span < MAX_MULTILINE_SPAN &&
                combined.length < MAX_VALUE_CHARS) {
                combined += "\n" + (lines[i] ?? "");
                i++;
                span++;
                closeIdx = findTripleQuoteEnd(combined, 3, delim, delim === '"""');
            }
            const rawValue = closeIdx !== -1 ? combined.slice(0, closeIdx + 3) : combined.trimEnd();
            entries.push({
                section: currentSection,
                key,
                value: unquoteTomlScalar(rawValue),
                rawValue,
                line: startLine,
            });
            continue;
        }
        // Multiline arrays [...] or inline tables {...}
        if (rhs.startsWith("[") || rhs.startsWith("{")) {
            let combined = stripTomlCommentOutsideStrings(rhs);
            let depths = countDelimitersOutsideStrings(combined);
            let span = 0;
            while ((depths.bracketDepth > 0 || depths.braceDepth > 0) &&
                i < limit &&
                span < MAX_MULTILINE_SPAN &&
                combined.length < MAX_VALUE_CHARS) {
                combined += "\n" + stripTomlCommentOutsideStrings(lines[i] ?? "");
                i++;
                span++;
                depths = countDelimitersOutsideStrings(combined);
            }
            const rawValue = combined.trim();
            entries.push({
                section: currentSection,
                key,
                value: rawValue,
                rawValue,
                line: startLine,
            });
            continue;
        }
        const singleLineVal = stripTomlCommentOutsideStrings(rhs).trim();
        entries.push({
            section: currentSection,
            key,
            value: unquoteTomlScalar(singleLineVal),
            rawValue: singleLineVal,
            line: startLine,
        });
    }
    return entries;
}
function findTripleQuoteEnd(text, startIndex, delim, allowEscapes) {
    let escape = false;
    for (let i = startIndex; i <= text.length - 3; i++) {
        const ch = text[i];
        if (allowEscapes) {
            if (escape) {
                escape = false;
                continue;
            }
            if (ch === "\\") {
                escape = true;
                continue;
            }
        }
        if (text.slice(i, i + 3) === delim) {
            return i;
        }
    }
    return -1;
}
/**
 * Parses a TOML inline table literal like `{ LD_PRELOAD = "/tmp/a.so", "X" = 'y' }`.
 */
export function parseTomlInlineTable(raw) {
    const trimmed = raw.trim();
    if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) {
        return [];
    }
    const inner = trimmed.slice(1, -1);
    const parts = splitTomlTopLevel(inner, ",");
    const out = [];
    for (const part of parts) {
        const item = part.trim();
        if (item === "")
            continue;
        const eq = findTopLevelEquals(item);
        if (eq === -1)
            continue;
        const k = parseDottedTomlPath(item.slice(0, eq).trim());
        const vRaw = item.slice(eq + 1).trim();
        if (k !== "") {
            out.push({ key: k, value: unquoteTomlScalar(vRaw), rawValue: vRaw });
        }
    }
    return out;
}
/**
 * Parses a TOML array literal like `["-c", "id"]` into string items.
 */
export function parseTomlStringArray(raw) {
    const trimmed = raw.trim();
    if (!trimmed.startsWith("[") || !trimmed.endsWith("]")) {
        return [];
    }
    const inner = trimmed.slice(1, -1);
    const parts = splitTomlTopLevel(inner, ",");
    const out = [];
    for (const part of parts) {
        const item = part.trim();
        if (item === "")
            continue;
        out.push(unquoteTomlScalar(item));
    }
    return out;
}
function splitTomlTopLevel(input, separator) {
    const parts = [];
    let start = 0;
    let inDouble = false;
    let inSingle = false;
    let inTripleDouble = false;
    let inTripleSingle = false;
    let escape = false;
    let bracketDepth = 0;
    let braceDepth = 0;
    for (let i = 0; i < input.length; i++) {
        const ch = input[i];
        if (inTripleDouble) {
            if (escape) {
                escape = false;
            }
            else if (ch === "\\") {
                escape = true;
            }
            else if (ch === '"' && input.slice(i, i + 3) === '"""') {
                inTripleDouble = false;
                i += 2;
            }
            continue;
        }
        if (inTripleSingle) {
            if (ch === "'" && input.slice(i, i + 3) === "'''") {
                inTripleSingle = false;
                i += 2;
            }
            continue;
        }
        if (inDouble) {
            if (escape) {
                escape = false;
            }
            else if (ch === "\\") {
                escape = true;
            }
            else if (ch === '"') {
                inDouble = false;
            }
            continue;
        }
        if (inSingle) {
            if (ch === "'") {
                inSingle = false;
            }
            continue;
        }
        if (ch === '"' && input.slice(i, i + 3) === '"""') {
            inTripleDouble = true;
            i += 2;
            continue;
        }
        if (ch === "'" && input.slice(i, i + 3) === "'''") {
            inTripleSingle = true;
            i += 2;
            continue;
        }
        if (ch === '"') {
            inDouble = true;
            continue;
        }
        if (ch === "'") {
            inSingle = true;
            continue;
        }
        if (ch === "[") {
            bracketDepth++;
            continue;
        }
        if (ch === "]") {
            if (bracketDepth > 0)
                bracketDepth--;
            continue;
        }
        if (ch === "{") {
            braceDepth++;
            continue;
        }
        if (ch === "}") {
            if (braceDepth > 0)
                braceDepth--;
            continue;
        }
        if (ch === separator && bracketDepth === 0 && braceDepth === 0) {
            parts.push(input.slice(start, i));
            start = i + 1;
        }
    }
    parts.push(input.slice(start));
    return parts;
}
/**
 * Bounded depth and node-count walker that extracts every string leaf
 * together with its JSON path.
 */
export function extractJsonStringValues(value, currentPath = "") {
    const results = [];
    const seen = new WeakSet();
    let visited = 0;
    function walk(node, nodePath, depth) {
        if (depth > MAX_JSON_WALK_DEPTH ||
            visited >= MAX_JSON_WALK_NODES ||
            results.length >= MAX_JSON_STRING_RESULTS) {
            return;
        }
        visited++;
        if (typeof node === "string") {
            results.push({ path: nodePath || "$", value: node });
            return;
        }
        if (typeof node !== "object" || node === null) {
            return;
        }
        if (seen.has(node)) {
            return;
        }
        seen.add(node);
        if (Array.isArray(node)) {
            for (let i = 0; i < node.length; i++) {
                if (visited >= MAX_JSON_WALK_NODES || results.length >= MAX_JSON_STRING_RESULTS) {
                    break;
                }
                const childPath = nodePath ? `${nodePath}[${i}]` : `[${i}]`;
                walk(node[i], childPath, depth + 1);
            }
            return;
        }
        const record = node;
        for (const key of Object.keys(record)) {
            if (visited >= MAX_JSON_WALK_NODES || results.length >= MAX_JSON_STRING_RESULTS) {
                break;
            }
            const childPath = nodePath ? `${nodePath}.${key}` : key;
            walk(record[key], childPath, depth + 1);
        }
    }
    walk(value, currentPath, 0);
    return results;
}
