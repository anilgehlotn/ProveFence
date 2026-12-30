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

### Packages are updated by hand

- **Choice:** Dependabot does not open pull requests, so there is no `dependabot.yml`. Once a month a person updates
  packages, as described in [CONTRIBUTING.md](../CONTRIBUTING.md#dependency-updates), and skips versions that are less
  than 7 days old, unless they fix a vulnerability. Dependabot alerts and the weekly audit stay on.
- **Why:** the maintainer reviews every update, and a bot's pull request can be merged by mistake. The wait gives
  others time to notice a bad release.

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

### `args` and `user_attrs` never contain NaN or infinity

- **Choice:** they are refused at every level, including nested lists and objects. A validator checks this,
  because Pydantic's `allow_inf_nan=False` setting alone misses them when the value is loaded from JSON.
- **Why:** rules compare both, and these numbers cannot be compared safely. They also become `null` when saved,
  so the value would change.

### `args` and `user_attrs` are at most 32 levels deep

- **Choice:** the outer object is level 1, and each list or object inside another adds one level. A deeper value
  gives a normal validation error.
- **Why:** both can hold outside data. Very deep data can crash code that reads it level by level, and real
  tools do not need it.

### Tool names follow the MCP rules

- **Choice:** a tool name has 1 to 128 characters: `A-Z`, `a-z`, `0-9`, `_`, `-` and `.`. The MCP specification of
  2026-07-28 says that names SHOULD follow this. ProveFence requires it, so a tool with another name, such as one
  with `/`, cannot be used.
- **Why:** a person approves a tool by its name. Hidden or look-alike characters could make one tool look like
  another.

### Names and IDs have no hidden characters

- **Choice:** IDs, codes, roles, approvers and policy versions must not contain control, invisible or
  text-direction characters, or start or end with a space. Letters from any language are allowed. The invisible
  joiners U+200C and U+200D, which a few Indian words use, are refused too.
- **Why:** two names that look the same could be different, and control characters can change what a terminal
  shows during an approval.

### Whole numbers have at most 1,000 digits

- **Choice:** a longer whole number in `args` or `user_attrs` is refused.
- **Why:** Python refuses to turn very long numbers into text, so such an action could fail when it is saved or
  shown. Real tools do not need them.

### An action ID has only one form

- **Choice:** `action_id` is a UUID in lowercase with dashes. Other ways to write a UUID are refused.
- **Why:** otherwise one action could have IDs that look different, which would confuse approvals and logs.

### Important text is never empty

- **Choice:** `tenant_id`, `agent_id`, `session_id`, `tool`, `code`, `message` and `policy_version` must not be
  empty, and neither must items in `user_roles`, `approvers` and `taint_reasons`. `user_id` and `rule_id` may be
  `None`, but not empty text. `expires_seconds` is 1 or more when set.
- **Why:** an empty ID could match the wrong record. `None` is the only way to say that there is no user or rule.

### All text can be saved as UTF-8

- **Choice:** text such as `"\ud800"`, which is half of a special character, is refused in text fields, list
  items, and the keys and values of `args`, `user_attrs` and `repeated_calls`.
- **Why:** Python allows it, but saving it to JSON fails. An action that cannot be saved cannot be logged.

### Error text does not show refused values

- **Choice:** the shared base class sets `hide_input_in_errors=True`. Product code never logs, prints or returns
  `errors()` or `json()` from a `ValidationError`, unless it leaves out the input with `include_input=False` and
  `include_context=False`. Field names and keys are still shown, including the names of unknown fields.
- **Why:** a refused value can be private, and logs must never hold raw personal data. The setting changes only
  the normal error text.

### Subjects, actions and decisions are frozen

- **Choice:** their fields cannot be replaced after creation. `SessionState` can change, and checks each new
  value. Product code never uses `model_construct`, or `model_copy` with `update`, because both skip the checks.
- **Why:** what was checked should be what is used. This does not protect values inside a list or dictionary, so
  approval must hash the action again before it runs. See [SPEC section 10](SPEC.md#10-approval).

### A server name has no dot

- **Choice:** a server name has 1 to 64 characters: `A-Z`, `a-z`, `0-9`, `_` and `-`. Tool names may have dots.
- **Why:** otherwise server `a.b` with tool `c`, and server `a` with tool `b.c`, would both become `a.b.c`. A
  rule for one tool could then allow the other.

### Saved models are loaded with `model_validate_json`

- **Choice:** do not use `json.loads` and then build the model.
- **Why:** strict mode accepts JSON text for values such as `risk` and `cost_inr` only when Pydantic reads the
  JSON itself.

### `core` never reads files or the clock

- **Choice:** the caller passes the policy text and the current time, already in the company's time zone.
- **Why:** the same input then always gives the same answer, and tests need no real files or dates.

### `core` has a list of allowed imports

- **Choice:** a test refuses every import in `core` that is not on its `ALLOWED` list. It also refuses `open`, `exec`,
  `eval`, `__import__`, `input`, `print` and reading the clock. Only the maintainer approves a new import.
- **Why:** a list of forbidden imports would miss every library that nobody thought of.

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

### The policy file is checked before its values are built

- **Choice:** `core` first reads the YAML in small pieces with `yaml.parse`, which builds no values. It refuses
  repeated keys, aliases, tags, deep nesting and values that YAML could change. Only then does it call
  `yaml.safe_load`, and strict models check the result.
- **Why:** `safe_load` alone keeps the last of two equal keys without a warning, so a deny rule could become an
  allow rule. It also turns `010` into 8 and `no` into false, and a small file with aliases can fill the memory.

### Every tool in a rule is listed under `tools`

- **Choice:** a policy with a rule for an unlisted tool is refused.
- **Why:** a spelling mistake in a deny rule would otherwise make that rule do nothing.

### Every policy part is written out

- **Choice:** all three limits are required. `ask_human` needs an approver and an expiry of at most one day. Rule IDs
  are unique in the whole file. Approval settings on other rules are refused.
- **Why:** a forgotten limit must not mean "no limit", and logs name a rule only by its ID.

### Values of different kinds are never compared

- **Choice:** a comparison gives yes, no or unreadable. Text and numbers, or true and 1, are unreadable together.
  `in` needs a real list, and `today` needs a real date written as `YYYY-MM-DD`.
- **Why:** guessing could let an action pass. For example, `"10"` is inside the text `"10-A"`, but it is not one of
  the user's batches.

### The caller removes the byte order mark

- **Choice:** some Windows programs put a hidden mark at the start of a file. The code that opens the file removes
  one. `core` refuses the mark everywhere. The command line ([M8-1 (#26)](https://github.com/anilgehlotn/ProveFence/issues/26))
  must do this.
- **Why:** `core` stays strict about hidden characters, and normal Windows files still work.

### A missing or invalid policy has the version `none`

- **Choice:** `policy_version` is `"none"` if the policy is missing or invalid.
- **Why:** every decision needs a version, and there is no valid file to calculate one from.

### Every decision has a code

- **Choice:** a decision made by a matching rule uses `RULE_ALLOWED`, `RULE_ASK` or `RULE_DENIED`, unless
  [SPEC section 6](SPEC.md#6-core-data-contracts) names another code.
- **Why:** logs and tests can then tell a rule's refusal from a missing rule.

### Counts include every earlier attempt

- **Choice:** `steps` and `repeated_calls` count every earlier attempt, also denied and rejected ones, but not the
  action being decided. `decide` only reads them, and the proxy adds to them. A count at its limit is denied. A cost is
  denied only above its limit.
- **Why:** an agent that keeps trying refused actions must also be stopped. The cost of the next call is not known yet,
  and a cost limit of 0 should still allow free calls.

### Ask rules with different approvers are denied

- **Choice:** if matching ask rules name different approvers, `decide` returns DENY with the code `APPROVAL_CONFLICT`. If
  the approvers are the same, in any order, it uses the shortest expiry and the ID of the first of those rules.
- **Why:** choosing one rule would ignore a person that another rule asks for. A refusal shows the mistake in the policy.

### No named approver works only in local mode

- **Choice:** a `TAINTED_SESSION` decision has empty `approvers` and expires after 300 seconds. Only in local mode does
  this mean "the person at the terminal". Any shared or server mode must deny if no approver is named.
- **Why:** the allow rule names nobody. On a shared server, "anybody" must never be able to approve.

### A server always gives a user ID

- **Choice:** only local mode may leave out `user_id`.
- **Why:** both the agent and the person must be allowed, and a server cannot check a person it does not know.

### High risk in one place is enough

- **Choice:** an action is high risk if the action or the policy says so.
- **Why:** if the two disagree, the safer answer is to ask.

### Text must be in Unicode NFC form

- **Choice:** the policy loader refuses other text in a condition. In `args` or `user_attrs` it is unreadable, so the
  action is denied. Nothing is converted.
- **Why:** the same letter can be stored in two ways. A `neq` or `not_in` rule would see two different texts and could
  allow the action. Converting could make the checked value differ from the one that the tool receives.

### Only `today` means today

- **Choice:** any other spelling, such as `Today`, `to day` or wide letters, is refused in a condition.
- **Why:** it would be compared as ordinary text, so a deny rule would quietly do nothing.

### A path goes only through objects

- **Choice:** a path through a list, text, a number, true, false or null is unreadable, even for `exists`.
- **Why:** an agent could otherwise avoid a deny rule by putting a value inside a list.

### A tainted session stays tainted

- **Choice:** no function in `core` clears the mark, and `SessionState` refuses to remove it. It checks in `__setattr__`,
  before the value changes. A saved session with reasons but no mark is refused. A new session starts clean.
- **Why:** the agent still remembers what it read, so a hidden instruction can work much later. A Pydantic "after"
  validator is not enough, because it raises an error but leaves the changed value in place.

### Tools that are not listed taint the session

- **Choice:** a tool that the policy does not list counts as reading outside content. So does every tool if there is no
  valid policy. An error from a tool counts as its result.
- **Why:** nobody has said that the tool is safe, and an error message can also hold hidden instructions.

### Taint reasons are fixed sentences

- **Choice:** a reason names only the tool, or says that the user gave content. `taint_by_user` takes no file name. The
  list stops at 20 reasons, but the session is always marked.
- **Why:** reasons are shown during approval and may be saved, so they must not hold private values. A limit stops the
  list from growing without end.

## Build order

### M6-2 also depends on M3-4

- **Choice:** [M6-2 (#18)](https://github.com/anilgehlotn/ProveFence/issues/18) waits for
  [M3-4 (#14)](https://github.com/anilgehlotn/ProveFence/issues/14), as well as #16 and #17.
- **Why:** the attack runner gives each agent a local HTTP MCP address (`mcp_url` in
  [SPEC section 8](SPEC.md#8-attack-fix-and-prove)). M3-4 adds the HTTP support that this needs.

## More choices

[TECHNOLOGY.md section 8](TECHNOLOGY.md#8-important-choices) explains why the project uses its own small
policy engine, one service, both SQLite and PostgreSQL, gVisor, and no blockchain.
