# Contributing to ProveFence

Thank you for helping. Issues labeled `good first issue` are a good place to start.

ProveFence is in early development. The SPEC describes the finished design, so do not assume that anything
in it already exists. If something is missing or unclear, ask in the issue. Do not guess.

## What to read

| File | When |
|---|---|
| [PROGRESS.md](PROGRESS.md) | First. It says what works now and which issue is next |
| [docs/DECISIONS.md](docs/DECISIONS.md) | Always. If it disagrees with the SPEC, it wins |
| [docs/SPEC.md](docs/SPEC.md) | Section 4 always, plus the sections linked in the issue |
| [docs/TECHNOLOGY.md](docs/TECHNOLOGY.md) | Before you add or choose a library |

## Set up

You need Git and [uv](https://docs.astral.sh/uv/getting-started/installation/). The
[GitHub CLI](https://cli.github.com) (`gh`) is useful for reading issues and opening pull requests.

```bash
git clone https://github.com/anilgehlotn/ProveFence.git
cd ProveFence
uv sync
uv run provefence --version
```

On an Intel Mac the first install is slow, because `cryptography` is built from source. Do not pin an older
version to avoid this.

## Checks

All four must pass before you ask for a review:

```bash
uv run ruff format --check
uv run ruff check
uv run mypy
uv run pytest
```

Use `uv run ruff format` to fix formatting. It also formats Python examples in Markdown files.

GitHub also checks every locked package, including development packages, for known vulnerabilities. To run the
same check yourself:

```bash
uv audit --locked --preview-features audit-command
```

If it fails, update the package. If no fix exists yet, follow
[SECURITY.md](SECURITY.md#when-a-vulnerability-has-no-fix-yet).

## Dependency updates

Update packages by hand once a month. Do not wait if the audit fails or a Dependabot alert appears.

1. Start a branch from an updated `main`:

   ```bash
   git switch main
   git pull
   git switch -c update-dependencies
   ```

2. **For Python packages**, see what is out of date. This command changes nothing:

   ```bash
   uv lock --upgrade --dry-run
   ```

   For each package, open `https://pypi.org/project/NAME/#history` and read the release notes. Skip versions that are
   less than 7 days old, unless they fix a vulnerability. Then run this once for each package that you update:

   ```bash
   uv lock --upgrade-package "NAME==VERSION"
   ```

   Then run `uv sync --locked`. If uv says there is no solution, `pyproject.toml` does not allow that version.
   Stop and ask before you change it.

3. **For GitHub Actions**, find the latest version of each action in `.github/workflows/`, and its date:

   ```bash
   gh api repos/OWNER/REPO/releases/latest --jq '.tag_name, .published_at'
   ```

   Use the same 7-day rule and read the release notes. Then find the full commit hash of that version:

   ```bash
   gh api repos/OWNER/REPO/commits/TAG --jq .sha
   ```

   Replace the old hash, and the version in the comment after it, in every file in `.github/workflows/`.

4. Run `git diff` and check that only the updates you expect are there.
5. Run the four checks and the audit command above.
6. Commit under your own account, push your branch and open a pull request.

These commands do not show the uv version in the workflow files, or the `uv_build` version in `pyproject.toml`. To
update uv, change it in every workflow file, check that `pyproject.toml` allows the matching `uv_build`, and check that
`uv audit` still works.

## Rules that must never be broken

These come from [SPEC section 4](docs/SPEC.md#4-rules-that-must-never-be-broken).

1. Detection guesses, policy decides. Fixed code makes the final decision, never an AI model.
2. Deny by default. A tool that no rule mentions is refused.
3. All outside content is untrusted: files, emails, web pages, tool results and model replies.
4. The agent never receives a tool password. Only the proxy holds it.
5. Both the agent and the person must be allowed.
6. High-risk actions fail closed. If the policy, approval or log cannot be reached, the action does not run.
7. Logs hold hidden or hashed values, never raw personal data or secrets.
8. A drafted rule never becomes active without a person's approval.
9. Attack tests run only against fake data and systems the user owns.

Also, `src/provefence/core` must never import network, database, command-line or AI model code. A test refuses every
import that is not on its allowed list. Ask before you add one.

Product code must never use Pydantic's `model_construct`, or `model_copy` with `update`. Both skip the safety
checks. Create a new model instead.

Product code must never log, print or return `errors()` or `json()` from a Pydantic `ValidationError` unless the
input is left out: `errors(include_input=False, include_context=False)`. Both can show private values. Field names
and keys are shown even then, including names that an outsider made up, so do not send them outside either.

If an issue seems to need one of these rules broken, stop and ask.

## How to complete an issue

1. **Read** the whole issue, its comments and every SPEC section it links to.
2. **Check "Depends on".** Every issue listed there must be closed. Trust the state shown on the issue
   itself, not tick marks in a list. With the GitHub CLI: `gh issue view NUMBER --json state`.
   If one is still open, **stop** and do not write code. Say which issue comes first. Check that issue's own
   "Depends on" list too, so you name one that can start now.
3. **Comment** on the issue if you are an outside contributor, so others know you are working on it.
4. **Branch** from an updated `main`, with a name such as `m1-2-policy-loader`. Fork the repository first
   if you cannot push to it.
5. **Build** only what this issue asks for. Put files where
   [SPEC section 5](docs/SPEC.md#5-architecture) shows them. Ask before you change the design. If you find
   another problem, report it separately.
6. **Test.** Cover normal, wrong and missing values, plus each rule above that the change touches. Every
   "Done when" item needs proof.
7. **Check.** Run all four checks and keep the real output. If something fails or was not run, say so.
8. **Update** [PROGRESS.md](PROGRESS.md): tick the issue, then correct "What works now", "Next issue" and
   "Known problems". Update other documents that the change makes wrong. Add an entry to
   [docs/DECISIONS.md](docs/DECISIONS.md) if you settled a question that later work depends on.
9. **Open a pull request** and fill in the [template](.github/pull_request_template.md), with `Closes #N`
   in the text. Include the check output, and mark each "Done when" item as pass or fail.
10. **Wait for review.** Only the maintainer merges pull requests.

An issue marked "Epic" is too large to build at once. Suggest smaller issues first and wait for agreement.

## Commits

- Commit under your own GitHub account. A GitHub `noreply` address keeps your email private.
- Write a short message that says what changed, such as `Add the core data models`.

## Never

- Guess a library function. Read the documentation or source of the version in `uv.lock`.
- Weaken, skip or delete a test to make it pass. Fix the code, or explain why the test is wrong and ask.
- Commit a secret, a real person's data or a private computer path. Use fake data only.
- Push to `main`, force-push a shared branch, or merge a pull request yourself.
- Say that something works when you have not run it.

Report security problems privately. See [SECURITY.md](SECURITY.md).
