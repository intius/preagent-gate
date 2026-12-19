import { type GateConfig } from "./types.js";
export declare const CONFIG_FILENAME = ".preagent-gate.json";
export declare const DEFAULT_CONFIG: GateConfig;
export declare const MAX_CONFIG_BYTES: number;
export declare function parseConfigJson(raw: string, label: string): Partial<GateConfig>;
export declare function mergeConfig(...layers: ReadonlyArray<Partial<GateConfig> | undefined>): GateConfig;
export declare function assertSafeGitRef(ref: string): string;
export interface LoadedConfig {
    readonly config: GateConfig;
    readonly source: "default" | "base-ref" | "file";
}
/**
 * Loads policy config safely. When `baseRef` is provided (diff/PR mode),
 * config is ALWAYS loaded from the trusted `baseRef` via `git show` so an
 * untrusted PR cannot weaken `.preagent-gate.json` in its own branch.
 */
export declare function loadConfig(options: {
    readonly repoRoot: string;
    readonly configPath?: string;
    readonly baseRef?: string;
    readonly overrides?: Partial<GateConfig>;
}): LoadedConfig;
