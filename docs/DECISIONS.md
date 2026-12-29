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

## Build order

### M6-2 also depends on M3-4

- **Choice:** [M6-2 (#18)](https://github.com/anilgehlotn/ProveFence/issues/18) waits for
  [M3-4 (#14)](https://github.com/anilgehlotn/ProveFence/issues/14), as well as #16 and #17.
- **Why:** the attack runner gives each agent a local HTTP MCP address (`mcp_url` in
  [SPEC section 8](SPEC.md#8-attack-fix-and-prove)). M3-4 adds the HTTP support that this needs.

## More choices

[TECHNOLOGY.md section 8](TECHNOLOGY.md#8-important-choices) explains why the project uses its own small
policy engine, one service, both SQLite and PostgreSQL, gVisor, and no blockchain.
