# Contributing

Thanks for helping harden `preagent-gate`.

## Ground Rules

- **Zero runtime dependencies.** Core scanning, parsing, sanitizing, and formatting must use Node.js built-ins only.
- **No shell interpolation.** Invoke `git` or subprocesses strictly with `execFileSync` / argument arrays and validate refs via `assertSafeGitRef`.
- **Linear/bounded parsing.** Avoid backtracking regexes on untrusted input; include a pathological-input timing test when adding parsers.
- **Fail closed.** Unparseable agent config files and unsafe symlinks must surface findings rather than silently passing.
- **Real tests.** Add focused `node:test` coverage for every rule change or bypass fix.

## Local Verification

```bash
npm install
npm run verify
```

`npm run verify` runs `typecheck`, builds `dist/`, executes the full test suite, and dogfoods `preagent-gate` against this repository. If you change `src/`, commit the rebuilt `dist/` output so the JavaScript GitHub Action stays runnable without an install step.
