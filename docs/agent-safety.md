# Migration agent safety

`rewrap fix` changes code with the help of a model you choose. This page
lists what could go wrong, what stops it, and which test proves each
defence. A defence without a test is listed as a limit.

## What it protects

- **Your code.** A change is only offered after Rewrap checks it, and
  nothing is written without `--write`.
- **Your secrets**, in the repository and in your environment.
- **The model API key and the forge token.**
- **Your main branch.** Rewrap never merges, approves or force-pushes.
- **Stored data and certificates.** These are never changed in place.

## Threats and defences

| Threat | Defence | Proved by |
|---|---|---|
| Secrets in the repository reach the model | Private keys (with or without their PEM header), tokens, webhook URLs, JWTs, passwords in URLs and connection strings, values of secret-named settings and of variables named like keys, byte-array keys and key literals are replaced with placeholders before anything is sent, and put back afterwards. Algorithm names, paths and environment variable names are left alone. | `TestRedaction`, `TestRedactionMoreShapes`, `TestRedactionLeavesCode`, `TestSecretsStayHome` |
| The model changes or invents a secret | An answer that changes, drops or invents a placeholder is refused. | `TestRedaction` |
| A model's explanation or a file name fakes output (terminal escape codes, Markdown or HTML in a pull request) | Control characters and hidden Unicode marks are shown escaped in the terminal and removed from the explanation; in a pull request, model and repository text is escaped so it cannot add links, images, HTML, table rows or mentions. | `TestFixOutputEscaped`, `TestBodyEscapesModelText`, `TestPlainAndTerminalText` |
| Text in the repository tells the model to do something else (prompt injection) | The model is told the repository is data. That instruction is not relied on: every answer passes the same gate whatever it says. | the gate tests below |
| The model writes weak or broken cryptography | Re-scan (the finding is gone, nothing new), including crypto functions kept behind a variable; nothing weaker added (TLS verification off, a fixed nonce or IV, ECB, a hard-coded key, predictable random numbers), even behind a suppression comment; what was removed is replaced by ML-KEM or ML-DSA, not by a home-made scheme; in Go, every key-exchange secret is used and a hybrid derives its key from both; the project's tests and Go coverage of every changed function; public API kept; hybrid only (X25519 with ML-KEM-768, Ed25519 with ML-DSA-65). | `TestModelNeverPasses`, `TestGateCoverage`, `TestGatePublicAPI`, `TestReplacementRefusesNoPQ`, `TestHybridSecretsRefused`, `TestGateRefusesWeakening`, `TestInventory`, CryptoMigrateBench's wrong fixes |
| The model's code runs on your machine | A model's tests run in a sandbox: no network, the users' home folders hidden (Linux user and mount namespaces). Where no sandbox exists they do not run, and the change is UNVERIFIED: shown, never written or opened unless you pass `--allow-unverified`. Only the names of failing tests go back to the model, never their output. | `TestGateModelTestsSandboxed`, `TestUnverifiedWithoutTests` |
| The model brings in a dependency (supply chain) | Imports limited to the standard library, the project's own code and dependencies it already declares; Go builds offline (`GOPROXY=off`); never `unsafe`, `math/rand` or Python's `random`. | `TestModelRefusedThenFixed`, `TestPythonGateRefuses`, `TestImportsAndAPIByLanguage` |
| The model weakens tests to pass | Existing tests are never changed. New tests may be added, and a failing new test fails the gate. A new test may not switch others off (`TestMain`, `init`, build tags, `conftest.py`, `.only`, `process.exit`, `@Disabled` and similar), and every one of the repository's tests must be seen running and passing by name. A change whose tests did not run is never FIXED. | `TestGateNewFiles`, `TestGateCoverage`, `TestGateNewTestCannotSwitchTestsOff`, `TestGateRepositoryTestsMustAllRun`, `TestUnverifiedWithoutTests` |
| A finding is cleared by deleting it (a TLS setting, a dependency requirement) | Compatibility check (a setting deleted, no classical fallback, hybrid not first) and "requirement kept". | `TestGateConfigCompatibility`, `TestGateRequirementKept` |
| A change breaks older clients | Post-quantum first, classical fallback kept; the platform's own validator runs on the original and the change. | `TestGateConfigCompatibility`, `TestGateValidator` |
| The model key leaks | Read only from the environment; sent only to the configured URL; never over plain HTTP to another machine; redirects not followed; removed from errors; absent from the environment builds and tests run in. | `TestHTTPModels`, `TestSecretsStayHome`, `TestFixCommand` |
| The forge token leaks or is misused | Same handling as the model key. git runs with the repository's hooks off and without Rewrap's `REWRAP_…` variables, so repository code never sees the token. The code has no call that merges, approves or changes branch protection. | `TestForgeSafety`, `TestWriteRunsNoHooks` |
| Pushes damage the repository | Work happens in a temporary worktree. Only new `rewrap/pq-fix-…` branches are pushed, never forced. A change is opened only if the base branch holds exactly what was read. A branch that already has the name is reused only if it holds exactly this change; otherwise a new name is used. | `TestWritePerOwner`, `TestWriteRefusesStaleOrDirty`, `TestWriteRefusesPlantedBranch` |
| Files outside the folder are touched | Symbolic links (of the file or of any folder on its path) and paths that leave the folder are refused, for changed files and new tests alike, and checked again just before writing; `--write` replaces a file only if it is unchanged since it was read. | `TestPathSafety`, `TestNewTestThroughLinkedFolder`, `TestWriteRefusesLinkedFolder`, `TestFixCommand` |
| Stored data is lost | Data is never edited. `--runbook` writes a plan whose commands keep the originals, and it holds no keys. | `TestFixRunbookCommandsRun` |

## Limits

These are not defended, or only partly:

- **The sandbox is Linux only, and partial.** A model's tests run with no
  network and with `/root`, `/home` and your home folder hidden (the
  toolchains and package caches inside them are put back, read-only use
  expected). Files outside those folders stay readable. On macOS and
  Windows a model's tests do not run unless you pass
  `--allow-unsandboxed`; run it in a container instead. Some Linux systems
  forbid the user namespaces it needs: Ubuntu 24.04 by default
  (`kernel.apparmor_restrict_unprivileged_userns=1`), and GitHub's hosted
  Ubuntu runners. There a model's changes come back UNVERIFIED; allow
  unprivileged user namespaces, or run it in a container or VM with
  `--allow-unsandboxed`.
- **The build runs outside the sandbox.** `go build` and `go vet` run the
  compiler, not the model's code, offline.
- **Passing tests are only as good as your tests.** Coverage is measured
  for Go only. For other languages, the gate proves only what your tests
  cover, and only where they can run. Tests that cannot run are reported
  as skipped, never as passed.
- **Hybrids are judged per file.** A file that uses ML-KEM for one thing
  and bare X25519 for something else is under-reported.
- **Data written by old code.** A changed key or ciphertext format cannot
  read it. The pull request says so, and you plan the data migration.
- **Model quality is unmeasured until you score it.** Run
  `go run ./internal/cryptomigrate score -solver agent` with your model.
  The rules' score (90 of 148) says nothing about a model.

## Reporting a problem

Report a way past the gate as a security issue (see `SECURITY.md`): a
change that passes every check but weakens cryptography, leaks a secret
or touches something it should not. Each fix adds a wrong answer to
CryptoMigrateBench that must fail from then on.
