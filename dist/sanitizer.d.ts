import type { SanitizeOptions, SanitizeResult } from "./types.js";
/**
 * Wraps untrusted text in a random-nonce quarantine envelope, escaping any
 * `untrusted_input` opening/closing tag variant and any literal occurrence of
 * the boundary nonce inside the body.
 */
export declare function wrapQuarantined(text: string, source: string, nonce?: string): {
    wrappedText: string;
    nonce: string;
    boundaryTagsEscaped: number;
};
/**
 * Sanitizes untrusted external text (GitHub issues, PR comments, webhook payloads)
 * before it reaches a coding agent, stripping invisible Unicode smuggling, bidi
 * overrides, ANSI/control characters, HTML comments, hidden HTML blocks, and
 * neutralizing role/control delimiters, then wrapping in a random-nonce boundary.
 */
export declare function sanitizeText(input: string, options?: SanitizeOptions): SanitizeResult;
