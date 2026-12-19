import { execFileSync } from "node:child_process";
import { existsSync, lstatSync, readFileSync, realpathSync } from "node:fs";
import path from "node:path";
import { isSeverity } from "./types.js";
export const CONFIG_FILENAME = ".preagent-gate.json";
export const DEFAULT_CONFIG = {
    failOn: "high",
    allowedMcpServers: [],
    allowedEnvVars: [],
    allowInstructionChanges: false,
    allowWorkflowChanges: false,
    allowLifecycleScriptChanges: false,
    ignoredPaths: [],
    disabledRules: [],
    maxFileBytes: 1_048_576,
    maxFiles: 5_000,
    maxInputBytes: 512_000,
    scanAllFiles: false,
};
export const MAX_CONFIG_BYTES = 64 * 1024;
function isStringArray(value) {
    return Array.isArray(value) && value.every((item) => typeof item === "string" && item.length <= 256);
}
function isPositiveInt(value, max) {
    return typeof value === "number" && Number.isInteger(value) && value > 0 && value <= max;
}
function hasDuplicateJsonObjectKeys(text) {
    const len = text.length;
    let i = 0;
    const skipWs = () => {
        while (i < len) {
            const ch = text.charCodeAt(i);
            if (ch === 32 || ch === 9 || ch === 10 || ch === 13)
                i++;
            else
                break;
        }
    };
    const readString = () => {
        if (text.charCodeAt(i) !== 34)
            return undefined;
        const start = i;
        i++;
        while (i < len) {
            const ch = text.charCodeAt(i);
            if (ch === 92) {
                i += 2;
                continue;
            }
            if (ch === 34) {
                i++;
                try {
                    return JSON.parse(text.slice(start, i));
                }
                catch {
                    return undefined;
                }
            }
            i++;
        }
        return undefined;
    };
    const stack = [];
    while (i < len) {
        skipWs();
        if (i >= len)
            break;
        const ch = text.charCodeAt(i);
        if (ch === 123) {
            stack.push({ type: "object", keys: new Set(), expectKey: true });
            i++;
        }
        else if (ch === 125) {
            stack.pop();
            i++;
        }
        else if (ch === 91) {
            stack.push({ type: "array" });
            i++;
        }
        else if (ch === 93) {
            stack.pop();
            i++;
        }
        else if (ch === 44) {
            const top = stack[stack.length - 1];
            if (top && top.type === "object")
                top.expectKey = true;
            i++;
        }
        else if (ch === 58) {
            const top = stack[stack.length - 1];
            if (top && top.type === "object")
                top.expectKey = false;
            i++;
        }
        else if (ch === 34) {
            const top = stack[stack.length - 1];
            const str = readString();
            if (str === undefined)
                return undefined;
            if (top && top.type === "object" && top.expectKey && top.keys) {
                if (top.keys.has(str))
                    return str;
                top.keys.add(str);
            }
        }
        else {
            i++;
        }
    }
    return undefined;
}
function assertNoSymlinkEscape(baseDir, targetPath, label) {
    const realBase = realpathSync(baseDir);
    const rel = path.relative(path.resolve(baseDir), targetPath);
    if (rel.startsWith("..") || path.isAbsolute(rel)) {
        throw new Error(`${label} escapes repository root: ${targetPath}`);
    }
    let current = path.resolve(baseDir);
    const segments = rel.split(path.sep).filter((s) => s.length > 0);
    for (const segment of segments) {
        current = path.join(current, segment);
        const st = lstatSync(current);
        if (st.isSymbolicLink()) {
            throw new Error(`${label} must not traverse symlink "${current}"`);
        }
    }
    const realTarget = realpathSync(targetPath);
    const realRel = path.relative(realBase, realTarget);
    if (realRel.startsWith("..") || path.isAbsolute(realRel)) {
        throw new Error(`${label} resolves outside repository root: ${targetPath}`);
    }
}
export function parseConfigJson(raw, label) {
    if (Buffer.byteLength(raw, "utf8") > MAX_CONFIG_BYTES) {
        throw new Error(`Config ${label} exceeds ${MAX_CONFIG_BYTES} byte limit`);
    }
    const stripped = raw.replace(/^\uFEFF/, "");
    const dupKey = hasDuplicateJsonObjectKeys(stripped);
    if (dupKey !== undefined) {
        throw new Error(`Config ${label} contains duplicate JSON key "${dupKey}"`);
    }
    const parsed = JSON.parse(stripped);
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
        throw new Error(`Config ${label} must be a JSON object`);
    }
    const obj = parsed;
    const out = {};
    if (obj["failOn"] !== undefined) {
        if (typeof obj["failOn"] !== "string" || !isSeverity(obj["failOn"])) {
            throw new Error(`Config ${label}: failOn must be one of low|medium|high|critical`);
        }
        out.failOn = obj["failOn"];
    }
    if (obj["allowedMcpServers"] !== undefined) {
        if (!isStringArray(obj["allowedMcpServers"])) {
            throw new Error(`Config ${label}: allowedMcpServers must be an array of strings`);
        }
        out.allowedMcpServers = obj["allowedMcpServers"];
    }
    if (obj["allowedEnvVars"] !== undefined) {
        if (!isStringArray(obj["allowedEnvVars"])) {
            throw new Error(`Config ${label}: allowedEnvVars must be an array of strings`);
        }
        out.allowedEnvVars = obj["allowedEnvVars"];
    }
    if (obj["allowInstructionChanges"] !== undefined) {
        if (typeof obj["allowInstructionChanges"] !== "boolean") {
            throw new Error(`Config ${label}: allowInstructionChanges must be a boolean`);
        }
        out.allowInstructionChanges = obj["allowInstructionChanges"];
    }
    if (obj["allowWorkflowChanges"] !== undefined) {
        if (typeof obj["allowWorkflowChanges"] !== "boolean") {
            throw new Error(`Config ${label}: allowWorkflowChanges must be a boolean`);
        }
        out.allowWorkflowChanges = obj["allowWorkflowChanges"];
    }
    if (obj["allowLifecycleScriptChanges"] !== undefined) {
        if (typeof obj["allowLifecycleScriptChanges"] !== "boolean") {
            throw new Error(`Config ${label}: allowLifecycleScriptChanges must be a boolean`);
        }
        out.allowLifecycleScriptChanges = obj["allowLifecycleScriptChanges"];
    }
    if (obj["ignoredPaths"] !== undefined) {
        if (!isStringArray(obj["ignoredPaths"])) {
            throw new Error(`Config ${label}: ignoredPaths must be an array of strings`);
        }
        out.ignoredPaths = obj["ignoredPaths"];
    }
    if (obj["disabledRules"] !== undefined) {
        if (!isStringArray(obj["disabledRules"])) {
            throw new Error(`Config ${label}: disabledRules must be an array of strings`);
        }
        out.disabledRules = obj["disabledRules"];
    }
    if (obj["maxFileBytes"] !== undefined) {
        if (!isPositiveInt(obj["maxFileBytes"], 10_485_760)) {
            throw new Error(`Config ${label}: maxFileBytes must be an integer between 1 and 10485760`);
        }
        out.maxFileBytes = obj["maxFileBytes"];
    }
    if (obj["maxFiles"] !== undefined) {
        if (!isPositiveInt(obj["maxFiles"], 100_000)) {
            throw new Error(`Config ${label}: maxFiles must be an integer between 1 and 100000`);
        }
        out.maxFiles = obj["maxFiles"];
    }
    if (obj["maxInputBytes"] !== undefined) {
        if (!isPositiveInt(obj["maxInputBytes"], 10_485_760)) {
            throw new Error(`Config ${label}: maxInputBytes must be an integer between 1 and 10485760`);
        }
        out.maxInputBytes = obj["maxInputBytes"];
    }
    if (obj["scanAllFiles"] !== undefined) {
        if (typeof obj["scanAllFiles"] !== "boolean") {
            throw new Error(`Config ${label}: scanAllFiles must be a boolean`);
        }
        out.scanAllFiles = obj["scanAllFiles"];
    }
    return out;
}
export function mergeConfig(...layers) {
    let result = { ...DEFAULT_CONFIG };
    for (const layer of layers) {
        if (!layer)
            continue;
        result = {
            failOn: layer.failOn ?? result.failOn,
            allowedMcpServers: layer.allowedMcpServers ?? result.allowedMcpServers,
            allowedEnvVars: layer.allowedEnvVars ?? result.allowedEnvVars,
            allowInstructionChanges: layer.allowInstructionChanges ?? result.allowInstructionChanges,
            allowWorkflowChanges: layer.allowWorkflowChanges ?? result.allowWorkflowChanges,
            allowLifecycleScriptChanges: layer.allowLifecycleScriptChanges ?? result.allowLifecycleScriptChanges,
            ignoredPaths: layer.ignoredPaths ?? result.ignoredPaths,
            disabledRules: layer.disabledRules ?? result.disabledRules,
            maxFileBytes: layer.maxFileBytes ?? result.maxFileBytes,
            maxFiles: layer.maxFiles ?? result.maxFiles,
            maxInputBytes: layer.maxInputBytes ?? result.maxInputBytes,
            scanAllFiles: layer.scanAllFiles ?? result.scanAllFiles,
        };
    }
    return result;
}
export function assertSafeGitRef(ref) {
    if (ref.length === 0 || ref.length > 256) {
        throw new Error(`Invalid git ref length: "${ref}"`);
    }
    if (ref.startsWith("-") || ref.endsWith(".lock") || ref === "." || ref === "/") {
        throw new Error(`Unsafe git ref: "${ref}"`);
    }
    if (!/^[A-Za-z0-9._/^~@{}+-]+$/.test(ref) ||
        ref.includes("..") ||
        ref.includes("//") ||
        ref.includes("\0")) {
        throw new Error(`Unsafe characters in git ref: "${ref}"`);
    }
    return ref;
}
/**
 * Loads policy config safely. When `baseRef` is provided (diff/PR mode),
 * config is ALWAYS loaded from the trusted `baseRef` via `git show` so an
 * untrusted PR cannot weaken `.preagent-gate.json` in its own branch.
 */
export function loadConfig(options) {
    if (options.configPath) {
        const resolved = path.resolve(options.repoRoot, options.configPath);
        if (!path.isAbsolute(options.configPath)) {
            assertNoSymlinkEscape(options.repoRoot, resolved, "Config path");
        }
        else {
            const stat = lstatSync(resolved);
            if (stat.isSymbolicLink() || !stat.isFile()) {
                throw new Error(`Config path must be a regular non-symlink file: ${resolved}`);
            }
            const parentDir = path.resolve(path.dirname(resolved));
            const parentReal = realpathSync(parentDir);
            const sameParent = process.platform === "win32"
                ? parentReal.toLowerCase() === parentDir.toLowerCase()
                : parentReal === parentDir;
            if (!sameParent) {
                throw new Error(`Config path must not traverse symlinked parent directories: ${resolved}`);
            }
        }
        const stat = lstatSync(resolved);
        if (stat.isSymbolicLink() || !stat.isFile()) {
            throw new Error(`Config path must be a regular non-symlink file: ${resolved}`);
        }
        const raw = readFileSync(resolved, "utf8");
        const fileConfig = parseConfigJson(raw, resolved);
        return {
            config: mergeConfig(fileConfig, options.overrides),
            source: "file",
        };
    }
    if (options.baseRef) {
        const safeRef = assertSafeGitRef(options.baseRef);
        try {
            const raw = execFileSync("git", ["show", `${safeRef}:${CONFIG_FILENAME}`], {
                cwd: options.repoRoot,
                encoding: "utf8",
                stdio: ["ignore", "pipe", "pipe"],
                maxBuffer: MAX_CONFIG_BYTES + 1024,
            });
            const baseConfig = parseConfigJson(raw, `${safeRef}:${CONFIG_FILENAME}`);
            return {
                config: mergeConfig(baseConfig, options.overrides),
                source: "base-ref",
            };
        }
        catch (err) {
            const stderr = err instanceof Error && "stderr" in err ? String(err.stderr ?? "") : "";
            const missingInRef = stderr.includes("does not exist in") ||
                stderr.includes("exists on disk, but not in") ||
                stderr.includes("Path '");
            if (missingInRef) {
                return {
                    config: mergeConfig(options.overrides),
                    source: "default",
                };
            }
            throw new Error(`Failed to load pinned config from ${safeRef}:${CONFIG_FILENAME}: ${err instanceof Error ? err.message : String(err)}`);
        }
    }
    const candidate = path.join(options.repoRoot, CONFIG_FILENAME);
    if (existsSync(candidate)) {
        const stat = lstatSync(candidate);
        if (stat.isSymbolicLink() || !stat.isFile()) {
            throw new Error(`Refusing to load symlinked config file: ${candidate}`);
        }
        const raw = readFileSync(candidate, "utf8");
        const fileConfig = parseConfigJson(raw, candidate);
        return {
            config: mergeConfig(fileConfig, options.overrides),
            source: "file",
        };
    }
    return {
        config: mergeConfig(options.overrides),
        source: "default",
    };
}
