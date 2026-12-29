# Decisions

Choices already made, and why. Do not change one without asking the maintainer first.
Add a new entry when an issue settles a question that later work depends on.

## Tools and packaging

### Python 3.12 with uv

- **Choice:** Python 3.12 is the base. uv installs Python and packages, and `uv.lock` is committed.
- **Why:** most AI libraries support Python, and a lock file gives everyone the same versions.

### The version is stored only in `pyproject.toml`

- **Choice:** code reads it with `importlib.metadata`. Never write the version in a second place.
- **Why:** two copies can disagree.

### `cryptography` arrives through `mcp`

- **Choice:** version 0.1 does not list it as a direct dependency. Do not pin an old version, even if
  the install is slow on an Intel Mac. Add it directly in version 0.5, when token maps need it.
- **Why:** the MCP SDK already installs it, and 0.1 needs only Python's `hashlib` and `hmac`. An old
  version of a security library can miss security fixes.

### `uv audit` checks for known vulnerabilities

- **Choice:** CI runs `uv audit` on every package in `uv.lock`, including development packages. The uv version
  is pinned in the workflow. If the command is removed or stops working, use `pip-audit` instead.
- **Why:** it reads `uv.lock` directly, needs no extra tool, and can ignore a problem only until a fix exists.
  `pip-audit` needs an export step and cannot do the last part. `uv audit` is still experimental, so the
  pinned version stops it from changing without notice.

### Dependabot pull requests are never merged

- **Choice:** Dependabot shows what is out of date. A person makes the same update on their own branch, as
  described in [CONTRIBUTING.md](../CONTRIBUTING.md#dependency-updates). It waits 7 days after a release.
- **Why:** every update is made and checked by a person, and the commit history lists only people. The wait
  gives others time to notice a bad release.

## Security

### Policy code decides, never an AI model

- **Choice:** the `decide` function makes every allow, deny or ask decision. Models may only give scores
  or suggestions. See [SPEC section 6](SPEC.md#6-core-data-contracts).
- **Why:** a model can be fooled by the text it reads. Fixed code gives the same answer every time and
  can be tested.

### Deny by default

- **Choice:** a tool that no rule mentions is refused.
- **Why:** a forgotten rule then causes a visible refusal, not a silent hole.

### `ask_human` is denied until M4-1 is built

- **Choice:** until [M4-1 (#15)](https://github.com/anilgehlotn/ProveFence/issues/15) adds terminal
  approval, the proxy denies every `ask_human` result with the code `APPROVAL_UNAVAILABLE`.
  `decide` still returns `ask_human`; only the proxy turns it into a refusal.
- **Why:** the proxy (M3) is built before approval (M4). High-risk actions must fail closed.

## Core details

### Models use strict types and `StrEnum`

- **Choice:** a value of the wrong type is refused, not converted. Fixed lists of values use `StrEnum`.
- **Why:** by default Pydantic turns `"no"` into `False` and `"5"` into `5`, which can hide a mistake in a
  security decision. Ruff rejects the older `(str, Enum)` form.

### Counts and costs are never negative

- **Choice:** `cost_inr`, `steps` and every `repeated_calls` count must be 0 or more. NaN and infinity are
  refused.
- **Why:** a negative or meaningless number could let a session pass its limits.

### `args` never contains NaN or infinity

- **Choice:** they are refused at every level, including nested lists and objects. A validator checks this,
  because Pydantic's `allow_inf_nan=False` setting alone misses them when `args` is loaded from JSON.
- **Why:** they cannot be compared safely, and they become `null` when saved, so the action would change.

### A server name has no dot

- **Choice:** a server name must not be empty or contain a dot. Tool names may have dots.
- **Why:** otherwise server `a.b` with tool `c`, and server `a` with tool `b.c`, would both become `a.b.c`. A
  rule for one tool could then allow the other.

### Saved models are loaded with `model_validate_json`

- **Choice:** do not use `json.loads` and then build the model.
- **Why:** strict mode accepts JSON text for values such as `risk` and `cost_inr` only when Pydantic reads the
  JSON itself.

### `core` never reads files or the clock

- **Choice:** the caller passes the policy text and the current time, already in the company's time zone.
- **Why:** the same input then always gives the same answer, and tests need no real files or dates.

### A time without a time zone is refused

- **Choice:** `decide` returns DENY with the code `INVALID_TIME` if `now` has no time zone. It checks this
  before it reads any rule.
- **Why:** without a time zone, `today` could mean the wrong date, and a rule could allow the wrong action.

### An unreadable value is denied

- **Choice:** if any rule for the tool has a condition whose value is missing, has the wrong type or cannot be
  compared, `decide` returns DENY with the code `INVALID_VALUE`. This covers action and user values, and
  allow, ask and deny rules. Only `exists` may check a missing value safely.
- **Why:** if such a condition were simply false, a deny rule could be skipped by leaving out a value or
  sending it as text. See the refund example in [SPEC section 7](SPEC.md#7-policy-file).

### A missing or invalid policy has the version `none`

- **Choice:** `policy_version` is `"none"` if the policy is missing or invalid.
- **Why:** every decision needs a version, and there is no valid file to calculate one from.

### Every decision has a code

- **Choice:** a decision made by a matching rule uses `RULE_ALLOWED`, `RULE_ASK` or `RULE_DENIED`, unless
  [SPEC section 6](SPEC.md#6-core-data-contracts) names another code.
- **Why:** logs and tests can then tell a rule's refusal from a missing rule.

## Build order

### M6-2 also depends on M3-4

- **Choice:** [M6-2 (#18)](https://github.com/anilgehlotn/ProveFence/issues/18) waits for
  [M3-4 (#14)](https://github.com/anilgehlotn/ProveFence/issues/14), as well as #16 and #17.
- **Why:** the attack runner gives each agent a local HTTP MCP address (`mcp_url` in
  [SPEC section 8](SPEC.md#8-attack-fix-and-prove)). M3-4 adds the HTTP support that this needs.

## More choices

[TECHNOLOGY.md section 8](TECHNOLOGY.md#8-important-choices) explains why the project uses its own small
policy engine, one service, both SQLite and PostgreSQL, gVisor, and no blockchain.
