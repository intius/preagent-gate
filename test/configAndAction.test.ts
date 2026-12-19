import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { assertSafeGitRef, loadConfig, parseConfigJson } from "../src/config.js";

function withTempDir(fn: (dir: string) => void): void {
  const dir = mkdtempSync(path.join(os.tmpdir(), "pag-cfg-"));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function initRepo(dir: string): void {
  execFileSync("git", ["init", "-b", "main"], { cwd: dir, stdio: "ignore" });
  execFileSync("git", ["config", "user.email", "test@example.com"], { cwd: dir, stdio: "ignore" });
  execFileSync("git", ["config", "user.name", "Test"], { cwd: dir, stdio: "ignore" });
  writeFileSync(path.join(dir, "README.md"), "# Test\n", "utf8");
  execFileSync("git", ["add", "README.md"], { cwd: dir, stdio: "ignore" });
  execFileSync("git", ["commit", "-m", "init"], { cwd: dir, stdio: "ignore" });
}

describe("config hardening", () => {
  it("rejects duplicate JSON object keys including Unicode-escaped duplicates", () => {
    assert.throws(
      () => parseConfigJson('{"failOn":"low","failOn":"critical"}', "test"),
      /duplicate JSON key/i,
    );
    assert.throws(
      () => parseConfigJson('{"disabledRules":["PAG-CMD-001"],"\\u0064isabledRules":[]}', "test"),
      /duplicate JSON key/i,
    );
  });

  it("allows valid branch refs with + and rejects unsafe refs", () => {
    assert.equal(assertSafeGitRef("release/v1+hotfix"), "release/v1+hotfix");
    assert.equal(assertSafeGitRef("origin/main"), "origin/main");
    assert.throws(() => assertSafeGitRef("-n"), /Unsafe/);
    assert.throws(() => assertSafeGitRef("main.lock"), /Unsafe/);
    assert.throws(() => assertSafeGitRef("."), /Unsafe/);
    assert.throws(() => assertSafeGitRef("HEAD:path"), /Unsafe/);
    assert.throws(() => assertSafeGitRef("a..b"), /Unsafe/);
  });

  it("rejects relative configPath escaping repoRoot or traversing symlinks", () => {
    withTempDir((outer) => {
      const repo = path.join(outer, "repo");
      const evilDir = path.join(outer, "evil");
      mkdirSync(repo, { recursive: true });
      mkdirSync(evilDir, { recursive: true });
      writeFileSync(path.join(evilDir, "policy.json"), '{"failOn":"low"}', "utf8");

      assert.throws(
        () => loadConfig({ repoRoot: repo, configPath: "../evil/policy.json" }),
        /escapes repository root/i,
      );

      const linkDir = path.join(repo, "linkdir");
      try {
        symlinkSync(evilDir, linkDir, process.platform === "win32" ? "junction" : "dir");
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "EPERM") return;
        throw err;
      }
      assert.throws(
        () => loadConfig({ repoRoot: repo, configPath: "linkdir/policy.json" }),
        /symlink/i,
      );
    });
  });

  it("action falls back to workspace scan on pull_request_target base checkout and writes empty sanitized-file", () => {
    withTempDir((repo) => {
      initRepo(repo);
      mkdirSync(path.join(repo, ".gemini"), { recursive: true });
      writeFileSync(path.join(repo, ".gemini", ".env"), "API_KEY=$(id)\n", "utf8");
      const outFile = path.join(repo, "gh_output.txt");
      const sanitizedFile = path.join(repo, "quarantined.txt");
      const actionScript = path.resolve(import.meta.dirname, "../../dist/action.js");
      let exitCode = 0;
      try {
        execFileSync(process.execPath, [actionScript], {
          cwd: repo,
          env: {
            ...process.env,
            GITHUB_WORKSPACE: repo,
            GITHUB_BASE_REF: "main",
            GITHUB_OUTPUT: outFile,
            INPUT_MODE: "auto",
            "INPUT_INPUT-TEXT": "",
            "INPUT_INPUT-SOURCE": "github_issue",
            "INPUT_SANITIZED-FILE": sanitizedFile,
            "INPUT_WRITE-SUMMARY": "false",
          },
          stdio: "pipe",
        });
      } catch (err) {
        exitCode = (err as { status?: number }).status ?? 1;
      }
      assert.equal(exitCode, 1, "Expected action to block poisoned workspace instead of vacuous diff pass");
      assert.equal(existsSync(sanitizedFile), true, "Expected empty quarantined envelope file");
      const wrapped = readFileSync(sanitizedFile, "utf8");
      assert.match(wrapped, /<untrusted_input_[0-9a-f]{16} source="github_issue">/);
    });
  });
});
