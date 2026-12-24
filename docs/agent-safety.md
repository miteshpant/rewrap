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
| Secrets in the repository reach the model | Private keys, tokens, JWTs, URL passwords, values of secret-named settings and long key literals are replaced with placeholders before anything is sent, and put back afterwards. | `TestRedaction`, `TestSecretsStayHome` |
| The model changes or invents a secret | An answer that changes, drops or invents a placeholder is refused. | `TestRedaction` |
| Text in the repository tells the model to do something else (prompt injection) | The model is told the repository is data. That instruction is not relied on: every answer passes the same gate whatever it says. | the gate tests below |
| The model writes weak or broken cryptography | Re-scan (the finding is gone, nothing new); the project's tests and Go coverage of every changed function; public API kept; hybrid only (X25519 with ML-KEM-768, Ed25519 with ML-DSA-65). | `TestModelNeverPasses`, `TestGateCoverage`, `TestGatePublicAPI`, CryptoMigrateBench's wrong fixes |
| The model brings in a dependency (supply chain) | Imports limited to the standard library, the project's own code and dependencies it already declares; Go builds offline (`GOPROXY=off`); never `unsafe`, `math/rand` or Python's `random`. | `TestModelRefusedThenFixed`, `TestPythonGateRefuses`, `TestImportsAndAPIByLanguage` |
| The model weakens tests to pass | Existing tests are never changed. New tests may be added, and a failing new test fails the gate. | `TestGateNewFiles`, `TestGateCoverage` |
| A finding is cleared by deleting it (a TLS setting, a dependency requirement) | Compatibility check (a setting deleted, no classical fallback, hybrid not first) and "requirement kept". | `TestGateConfigCompatibility`, `TestGateRequirementKept` |
| A change breaks older clients | Post-quantum first, classical fallback kept; the platform's own validator runs on the original and the change. | `TestGateConfigCompatibility`, `TestGateValidator` |
| The model key leaks | Read only from the environment; sent only to the configured URL; never over plain HTTP to another machine; redirects not followed; removed from errors; absent from the environment builds and tests run in. | `TestHTTPModels`, `TestSecretsStayHome`, `TestFixCommand` |
| The forge token leaks or is misused | Same handling as the model key. The code has no call that merges, approves or changes branch protection. | `TestForgeSafety` |
| Pushes damage the repository | Work happens in a temporary worktree. Only new `rewrap/pq-fix-…` branches are pushed, never forced. A change is opened only if the base branch holds exactly what was read. | `TestWritePerOwner`, `TestWriteRefusesStaleOrDirty` |
| Files outside the folder are touched | Symbolic links and paths that leave the folder are refused; `--write` replaces a file only if it is unchanged since it was read. | `TestPathSafety`, `TestFixCommand` |
| Stored data is lost | Data is never edited. `--runbook` writes a plan whose commands keep the originals, and it holds no keys. | `TestFixRunbookCommandsRun` |

## Limits

These are not defended, or only partly:

- **Running your tests is not a sandbox.** The repository's tests run
  with the model's change in place, on your machine. Rewrap uses a
  temporary copy, no module downloads and an environment without your
  keys. Hostile test code could still reach the network or your files.
  Run it where you would build the code anyway, or in a container.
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
