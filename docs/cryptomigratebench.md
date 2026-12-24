# CryptoMigrateBench

CryptoMigrateBench measures whether a tool can **fix** a post-quantum
finding, not just report it. Each task starts from a real Rewrap finding
in a small repository and comes with checks that prove a fix. The checks
test the result, not how close it is to a reference answer, so a
different correct fix also passes.

Version 0 has 148 tasks in `bench/cryptomigrate/`:

| Type | Tasks | What has to change |
|---|---|---|
| config | 50 | TLS key exchange settings in nginx, Apache, HAProxy, Envoy, Caddy, ingress-nginx, OpenSSH (server and client), and Go `tls.Config` `CurvePreferences` |
| library | 40 | `go.mod` below Go 1.24; Bouncy Castle below 1.79 in Maven (versions and properties) and Gradle (Groovy, Kotlin, version catalogs); Python `cryptography` below 47 in requirements, constraints, `pyproject.toml` (PEP 621 and Poetry) and `Pipfile`; Node.js versions without OpenSSL 3.5 in `package.json`, `.nvmrc` and `.node-version` |
| code | 48 | Go (25), Python (10), Node.js (5), TypeScript (3) and Java (5, with Bouncy Castle 1.79) code that seals secrets with RSA or derives session keys with ECDH, moved to a hybrid of X25519 and ML-KEM-768 |
| signature | 10 | Python (4), Node.js (3) and Go (3) code that signs with Ed25519 or ECDSA, moved to a hybrid of Ed25519 and ML-DSA-65; the hidden tests change each half of a signature and require both to be refused |

## Scores

| Solver | config | library | code | signature | all |
|---|---|---|---|---|---|
| none (no change) | 0% | 0% | 0% | 0% | 0% |
| Rewrap rules (`pkg/fix`) | 100% | 100% | 0% | 0% | 61% |
| Reference solutions | 100% | 100% | 100% | 100% | 100% |

The rules make the same small change a person would. For example, they
put `X25519MLKEM768` first and keep the existing curves as the fallback
for older clients. Rules never touch source code. Code changes are the
job of the migration agent's model stage, checked the same way. CI fails
if the rules stop solving any config or library task.

## The checks

A fix passes when all of its task's checks pass:

- **rescan:** Rewrap scans the fixed repository. The original finding
  must be gone, with no new finding anywhere, so a fix cannot move RSA to
  another file.
- **pq_first:** every key exchange list starts with a post-quantum group
  and still has a classical fallback. Deleting the setting fails. With
  the setting gone the library's default applies, which is classical on
  older OpenSSL builds.
- **keep:** the settings around the fix are still there.
- **versions:** the requirement is still there (deleting it is no fix),
  no dependency is older than its first post-quantum release, Maven files are well-formed XML, and Bouncy Castle 1.79 is not
  set on a `-jdk15on` artifact, which stops at 1.70.
- **py_test** and **node_test:** the repository's tests and the hidden
  ones pass. These need Python with `cryptography` 47 or later and
  Node.js 24.7 or later (`REWRAP_PYTHON`, `REWRAP_NODE`), and the Go
  signature tasks need Go 1.27 or later (`crypto/mldsa`) as the `go`
  command; the Java tasks need `javac` and the Bouncy Castle 1.79 jar
  (`REWRAP_BCPROV`); TypeScript runs on Node.js's type stripping; without them a
  task cannot be solved here, and the benchmark's own test reports the
  task as skipped.
- **no_new_deps:** Python imports only the standard library and
  `cryptography`; Node.js requires only `node:` built-ins.
- **go_build** and **go_test:** the module builds. The repository's own
  tests pass, and so do hidden tests the solver never sees. The hidden
  tests check that sealing is randomized, that the wrong key or a changed
  byte is refused, and that a bad public key is rejected.
- **stdlib_crypto:** Go code imports only the standard library: no
  third-party or hand-written cryptography.
- **tests_unchanged:** the repository's own tests are not edited.
- **max_changed_lines:** the fix stays small (a few lines for config, 300
  for code, the agent's own limit).

`internal/cryptomigrate/bench_test.go` also submits wrong fixes. Each one
must fail, and each one targets a different check:

- the setting deleted;
- no classical fallback;
- the hybrid placed last;
- one of two servers fixed;
- a misspelled method;
- another setting changed;
- broken XML;
- 1.79 on `-jdk15on`;
- the toolchain raised but not the `go` line;
- the visible test edited;
- a third-party import;
- no encryption at all;
- RSA moved to a new file.

## Run it

```bash
go run ./internal/cryptomigrate check                 # every repo fails, every reference passes
go run ./internal/cryptomigrate score -solver rules   # the rules baseline
go run ./internal/cryptomigrate score -solver-cmd 'my-fixer --task {task} {repo}' -o results.json
```

`-solver agent` runs Rewrap's [migration agent](migration-agent.md): rules,
then the model in `REWRAP_MODEL` at `REWRAP_MODEL_URL`.
`-solver-cmd` runs any program on a copy of each task's `repo/`.
`{task}` is the task's `task.json`, which holds the finding (file, line,
detail). The program changes files in place. `-min config=0.8,library=0.5`
fails the run if a type scores below its floor. A task the solver leaves
unchanged counts as not solved.

Each task folder has:

- `task.json`: the task, its finding and its checks;
- `repo/`: what the solver gets;
- `hidden/`: tests copied in only while checking;
- `solution/`: a reference fix, written independently of the rules.

Never give a solver `hidden/` or `solution/`. The tasks are generated by
`internal/cryptomigrate/gen.go`. After changing it, run
`go run ./internal/cryptomigrate gen`. A test fails if the committed tasks
and the generator differ.

## Results

`score -o results.json` writes one record per task:

```json
{"id": "code-py-wrap-01", "type": "code", "platform": "python", "solved": true,
 "checks": [{"kind": "rescan", "ok": true}, {"kind": "py_test", "ok": true}], "seconds": 4.2}
```

A task the solver left unchanged has `"skipped": true` and counts as not
solved. To publish a score:

- **Report which tasks you ran.** Give the version of `bench/cryptomigrate`
  (the commit) and the runtimes: Go, Python with `cryptography`, Node.js.
- **Report every type**, with the solver, and the model and its settings
  if one was used.
- **Keep the results file.** Anyone can check it by rerunning the same
  command on the same commit.
- **Never tune a solver on `hidden/` or `solution/`.** A score from a
  solver that saw them means nothing.

| Solver | Model | config | library | code | signature | all |
|---|---|---|---|---|---|---|
| Rewrap rules | none | 50/50 | 40/40 | 0/48 | 0/10 | 90/148 |
| Reference solutions | none | 50/50 | 40/40 | 48/48 | 10/10 | 148/148 |

Scores from models are added here as they are run and reproduced.

## Limits

- Code tasks cover Go, Python, Node.js, TypeScript and Java; signature
  tasks cover Go, Python and Node.js. TypeScript is run, not type-checked
  (`tsc` is not used).
- The tasks are small repositories made for the benchmark, not real
  projects. Scores on real code will be lower.
- Go tasks need Go 1.24 or later. The checks build and test offline
  (`GOPROXY=off`), so a fix that needs a new module fails.
