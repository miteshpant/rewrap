# Migration agent: `rewrap fix`

`rewrap fix` fixes the findings Rewrap reports in a local checkout:

- TLS and SSH server configurations;
- dependency files (`go.mod`, Maven, Gradle);
- Go code that uses RSA or ECDH for key exchange or encryption.

It is in `rewrap` and `rewrap-remediator`. It never merges. Its output is a
checked change for a person to review: a diff, files written with
`--write`, or pull requests with `--pr`.

```bash
rewrap fix ./my-service                    # show the changes; nothing is written
rewrap fix --write ./my-service            # write the changes that passed every check
rewrap fix --patch fix.diff ./my-service   # save them as one diff
```

## How it works

1. **Scan.** Rewrap scans the folder. Each finding in a configuration,
   dependency file or source file becomes a task.
2. **Rules first.** A deterministic rule (`pkg/fix`) makes the smallest
   correct change. For example, it puts `X25519MLKEM768` first and keeps
   the classical curves as the fallback, or it raises Bouncy Castle to
   1.79. Rules handle every configuration and dependency task in
   [CryptoMigrateBench](cryptomigratebench.md).
3. **A model second, only if you set one.** Rules never edit source code.
   With a model configured, the agent sends it the finding, the file and
   its package for reference. Secrets are redacted first (see below). The
   model answers with an explanation and the new file. A refused answer is
   sent back with the reasons, up to `--attempts` (default 3).
4. **The gate.** A change is offered only if no check fails. Every check
   is listed in the output as *passed*, *failed* or *skipped*. A skipped
   check could not run on this machine and is never counted as passed.

   | Check | Applies to | Fails when |
   |---|---|---|
   | re-scan | all | Rewrap still reports the finding (a crypto function kept behind a variable counts), or the changed file or a new test has a finding |
   | post-quantum replacement | source code | a classical key exchange or signature was removed and no ML-KEM or ML-DSA replaces it (a hash of the public key, an HMAC, plain text) |
   | hybrid secrets | Go | a secret from `ECDH`, `Encapsulate` or `Decapsulate` is discarded or never used, or a hybrid never combines the two secrets into one key |
   | no weakening | source code | the change adds TLS verification switched off (`InsecureSkipVerify`, `verify=False`, `NODE_TLS_REJECT_UNAUTHORIZED`, `rejectUnauthorized: false`), a fixed nonce or IV, ECB mode, a hard-coded key or predictable random numbers that the original did not have; a `rewrap:ignore` comment does not hide it |
   | new tests | when the change adds tests | a new test could switch others off: `TestMain`, `init`, build tags, `os.Exit`, skips; `conftest.py`, pytest hooks, patching `unittest`; `.only`, `.skip`, `process.exit`; `@Disabled`, `System.exit` |
   | size | all | more than 300 lines change, new tests included |
   | tests untouched | all | an existing test would change |
   | new files | all | a new file is not a `_test.go` next to the changed file, or the name exists |
   | compatibility | TLS and SSH configuration, Go `CurvePreferences` | the post-quantum group is not first, no classical group is left for older clients, or a setting was deleted |
   | validator | nginx, HAProxy, Apache, Caddy, Envoy, OpenSSH | the platform's own check (`nginx -t`, `haproxy -c`, `sshd -t` and so on) accepts the original but rejects the change; skipped when the tool is not installed or rejects the original too |
   | requirement kept | dependency files | the requirement (`go` line, Bouncy Castle, `cryptography`, `engines.node`, `.nvmrc`) was deleted instead of raised: that clears the finding but leaves whatever version is installed |
   | well-formed | Maven | `pom.xml` no longer parses |
   | imports | Go | an import is not in the standard library, or is `unsafe` or `math/rand` |
   | imports | Python, JavaScript, TypeScript, Java | an import is new and is neither the standard library, the project's own code, nor a dependency the project already declares (`requirements`, `pyproject.toml`, `package.json`, Bouncy Castle in `pom.xml` or Gradle); Python's `random` is refused |
   | public API | Go | an exported name is removed or its signature changes |
   | public API | Python, JavaScript, TypeScript, Java | a public function, class or export is removed; in Java, a public method's parameter types change |
   | build, vet, tests | Go | `go build`, `go vet` or `go test` fails in a temporary copy of the module, offline, or one of the repository's own tests is not seen passing by name |
   | syntax | Python, JavaScript | Python's parser or `node --check` rejects the file |
   | tests | Python, JavaScript, TypeScript, Java | the project's tests (`pytest` or `unittest`, `npm test` or `node --test`, `mvn -o test` or `gradle --offline test`) pass on the original but fail with the change, in temporary copies, or a test the repository defines is not seen passing by name; skipped when they cannot run here or fail on the original too |
   | coverage | Go | a changed or new function never runs in a test, or tests run less than half of the changed statements; reported as not measured for other languages |

   A model may add a new test file to cover its change. It may never edit
   an existing test, and a failing new test fails the gate. A change that
   fails is reported as *needs person*, with every problem.

   A model's tests run in a sandbox on Linux: no network, and the home
   folders hidden. Only the names of failing tests go back to the model.
   A model's change whose tests could not run (no sandbox, no test runner,
   no test at all) is reported as *unverified*: it is shown with its diff
   but not written or opened. `--allow-unverified` writes or opens it
   anyway, marked as such; `--allow-unsandboxed` runs a model's tests
   where no sandbox exists. See [the safety page](agent-safety.md).
5. **Write, if asked.** `--write` replaces only files that still match what
   the agent read, and keeps their permissions. It creates new tests only
   where no file exists.

## Runbooks for data and certificates

Some findings cannot be fixed by editing a file: archives encrypted under
RSA or elliptic-curve keys, and certificates and keys to reissue.
`--runbook FILE` writes a Markdown plan for them:

```bash
rewrap fix --runbook pq-runbook.md ./data
```

- **Stored data**, by format, with what each needs. RWP, OpenPGP, age,
  CMS and encrypted ZIP are migrated by `rewrap-remediator migrate`; JWE
  and `openssl enc` output need their source. The steps:
  1. back up;
  2. `plan` (a preview that writes nothing);
  3. `migrate`, with a journal, keeping the originals;
  4. scan again;
  5. retire the old files and keys after the retention period.
- **Certificates and keys**, soonest expiry first, expired ones at the
  top. Key exchange comes first, then reissue at renewal (ACME, AWS
  Certificate Manager or cert-manager through `rewrap-remediator cert`)
  with shorter lifetimes.
- **It changes nothing and holds no key material.** Key paths are
  placeholders; the commands run as written once you fill them in, which
  a test proves on the demo data. Every command and flag is checked
  against the real program in a test.
- **It names the program you have.** A runbook from the all-in-one
  `rewrap` uses `rewrap` in every command. One from `rewrap-remediator`
  uses `rewrap-remediator`, and `rewrap-scanner` to scan.
- **File names are shown as written.** A name with backticks, new lines
  or Markdown cannot add text or commands to the runbook.

## Pull requests

```bash
export REWRAP_GITHUB_TOKEN=...      # or REWRAP_GITLAB_TOKEN
rewrap fix --pr ./my-service        # one request per CODEOWNERS owner
rewrap fix --pr --draft --one-pr --model <name> --model-url http://localhost:11434/v1 ./my-service
```

`--pr` opens the checked changes as pull requests (GitHub) or merge
requests (GitLab):

- **One request per owner.** Changes are grouped by the owners
  `CODEOWNERS` gives each file. Those owners are asked to review.
  `--one-pr` puts every change in one request.
- **Your checkout is not touched.** The change is committed in a
  temporary git worktree on the base branch, by default the remote's
  default branch (`--base` to choose another).
- **The base must match what was read.** A file that differs between your
  checkout and the base branch is not opened: it would mix other work into
  the request. The output says which file and why.
- **Only new `rewrap/pq-fix-…` branches are pushed, never forced.** The
  branch name comes from the change. Running it again finds the open
  request instead of opening a second one. A branch with that name is
  reused only if it holds exactly this change, as one commit on the base
  branch. If someone else made it first with other content, Rewrap leaves
  it alone and pushes to a new branch with a random suffix.
- **What the description says.** For each finding: what fixed it and why,
  and every gate check with its result. A check that was skipped is called
  out to verify by hand. Changes made by a model carry a warning about
  existing data in the old format. Text written by the model or taken from the
  repository (the explanation, file names, finding details) is shown as
  plain text: it cannot add links, images, HTML, table rows or
  @-mentions that notify people.
- **Never merges.** Rewrap does not merge, approve or change branch
  protection. The code has no call that could.
- **The token.** It is read from `REWRAP_GITHUB_TOKEN` or
  `REWRAP_GITLAB_TOKEN`, never a flag. It is sent only to the forge's API
  over https, with no redirects followed, and is removed from errors. It
  needs permission to open requests and nothing more. The push itself uses
  your own git credentials.
- **No repository hooks.** git runs with the repository's hooks switched
  off, and without Rewrap's own `REWRAP_…` variables (the forge token and
  the model key) in its environment. Your git settings, credential helpers
  and SSH agent are used as before.
- **The forge.** It is worked out from the remote: github.com, gitlab.com,
  or `--forge github|gitlab --forge-api URL` for GitHub Enterprise and
  self-hosted GitLab.

## Models

No model is used unless you set one. Two kinds of API work:

| `--model-api` | Works with | Example `--model-url` |
|---|---|---|
| `openai` (default) | Ollama, vLLM, LM Studio, llama.cpp server, most hosted services | `http://localhost:11434/v1` |
| `anthropic` | Anthropic's Messages API | `https://api.anthropic.com` |

```bash
# A model on your own machine: nothing leaves it.
rewrap fix --model <name> --model-url http://localhost:11434/v1 ./my-service

# A hosted model: the key is read from the environment, never from a flag.
export REWRAP_MODEL_API_KEY=...
rewrap fix --model-api anthropic --model <name> --model-url https://api.anthropic.com ./my-service
```

The same settings can be set as environment variables: `REWRAP_MODEL`,
`REWRAP_MODEL_URL` and `REWRAP_MODEL_API`.

## What a model is sent, and what it is not

- **Sent:**
  - the finding (format, risk, detail, Rewrap's advice);
  - the file to change;
  - for Go, the package's other files and `go.mod`, marked "for
    reference only".

  The limit is about 160 KB a task.
- **Not sent: secrets.** Before anything leaves, these are replaced with
  placeholders (`REWRAP_REDACTED_1`):
  - private keys (PEM, OpenSSH, PGP);
  - API tokens (AWS, GitHub, GitLab, Slack, Google, OpenAI, Stripe,
    SendGrid, Twilio and others) and webhook URLs (Slack, Discord, Teams);
  - JWTs;
  - passwords in URLs and connection strings, even short ones;
  - values of settings named like secrets, including Azure `AccountKey=`;
  - string values of variables whose name ends in "key" (`signingKey`,
    `HMAC_KEY`), unless the value is an algorithm name, a path or an
    environment variable name;
  - byte arrays of 16 bytes or more (`{0x8f, 0x1a, …}`, `b"\x8f…"`);
  - base64 key bodies without their PEM header, padded base64 literals,
    and long hex or base64 literals.

  The secrets are put back in the answer. If an answer changes, drops or
  invents a placeholder, it is refused, and a person makes that change.
  The output says how many values were withheld.
- **The key** goes only in the request header, only to `--model-url`. It
  is never sent over plain HTTP to another machine. Redirects are not
  followed. Error messages are cleaned of it. Builds and tests of a change
  run without it, in a minimal environment.
- **Text in your repository is data.** The model is told to ignore
  instructions found in files. Whatever it does, the checks above decide.

## Limits

- **It runs your tests.** It runs the repository's own tests, with the
  model's change in place, on your machine. The run uses a temporary copy,
  no module downloads and a minimal environment. That is not a sandbox
  against hostile code, so run it on code you would build anyway.
- **What it fixes.**
  - **Configuration and dependencies:** rules fix TLS and SSH settings,
    `go.mod`, Bouncy Castle, Python `cryptography` and Node.js versions.
  - **Code:** a model fixes Go, Python, JavaScript, TypeScript and Java,
    using the hybrid APIs listed below.
  - **Signatures:** a model moves Ed25519 and ECDSA to a hybrid with
    ML-DSA-65.
  - **Stored data and certificates:** `--runbook` writes a plan; they are
    never changed in place.
- **Checks by language.** Go gets every check, including coverage.
  Python and JavaScript also get a syntax check. For the other languages,
  the tests prove only what the project's own tests cover, and only where
  they can run.
- **Files.** Files over 64 KB, symbolic links and files inside archives
  are not edited.
- **A passing change is not a reviewed change.** The checks prove the
  finding is gone and your tests still pass. They do not prove your tests
  cover everything. Review every change before you commit it.

## The hybrid, by language

The model is told which APIs to use. Each was checked against the
library's documentation or an installed copy:

| Language | Needs | X25519 | ML-KEM-768 | KDF and AEAD |
|---|---|---|---|---|
| Go | Go 1.24 | `crypto/ecdh` | `crypto/mlkem` | `crypto/hkdf`, AES-GCM |
| Python | `cryptography` 47 | `X25519PrivateKey` | `MLKEM768PrivateKey`; `encapsulate()` returns (secret, ciphertext) | `HKDF`, `AESGCM` |
| Node.js | 24.7 | `generateKeyPairSync('x25519')` | `generateKeyPairSync('ml-kem-768')`, `encapsulate()` / `decapsulate()` | `hkdfSync`, `aes-256-gcm` |
| Java | JDK 24, or Bouncy Castle 1.79 | `XDH` | `KEM.getInstance("ML-KEM")` | HKDF (Bouncy Castle or `javax.crypto.KDF`), `AES/GCM/NoPadding` |

Signatures become a hybrid of Ed25519 and ML-DSA-65. The public key
carries both keys and the signature both signatures, and it verifies
only if both do. ML-DSA comes from `crypto/mldsa` (Go 1.27),
`MLDSA65PrivateKey` (Python `cryptography` 47), `ml-dsa-65` keys
(Node.js 24.7) or `Signature.getInstance("ML-DSA")` (Java 24). Rewrap's
scanner treats Ed25519 or ECDSA beside ML-DSA in the same file as that
hybrid; RSA never, since RSA may be encryption.

## Safety

[Migration agent safety](agent-safety.md) lists each threat, what stops
it and the test that proves it, and what is not defended.

## Scoring it

```bash
REWRAP_MODEL=<name> REWRAP_MODEL_URL=http://localhost:11434/v1 \
  go run ./internal/cryptomigrate score -solver agent
```

This runs the agent on the 148 tasks of
[CryptoMigrateBench](cryptomigratebench.md). Rules alone solve 90: every
configuration and library task. The 58 code and signature tasks measure
the model.
