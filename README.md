# ProveFence

**Attack your AI agent, fix the hole, prove it's closed.**

ProveFence will be an open-source security tool for AI agents that use MCP tools:

1. **Attack:** run safe tests on your own agent.
2. **Explain:** see the exact action that got through.
3. **Fix:** draft the smallest rule that stops it.
4. **Prove:** replay attacks and normal requests.
5. **Protect:** enforce the approved rule through a local proxy.

> **Status:** early development. There is no working release yet. Do not use it to protect real data.

No security tool stops every attack. ProveFence will publish what it misses as well as what it blocks.

## Set up for development

You need [Git](https://git-scm.com) and [uv](https://docs.astral.sh/uv/getting-started/installation/).
uv uses Python 3.12 for this project and does not change your system Python.

```bash
git clone https://github.com/anilgehlotn/ProveFence.git
cd ProveFence
uv sync
uv run provefence --version
```

> **Intel Macs:** the first install can take a few minutes and may need
> [Rust](https://rustup.rs) and OpenSSL, because `cryptography` is built from source.

Run these checks before you open a pull request:

```bash
uv run ruff format --check
uv run ruff check
uv run mypy
uv run pytest
```

## Project documents

| File | What it holds |
|---|---|
| [PROGRESS.md](PROGRESS.md) | What works now, the next issue and all task issues |
| [docs/SPEC.md](docs/SPEC.md) | The full technical design |
| [docs/TECHNOLOGY.md](docs/TECHNOLOGY.md) | Each library, and when to add it |
| [docs/DECISIONS.md](docs/DECISIONS.md) | Choices already made, and why |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How to complete an issue, and the rules to follow |

## Follow or join the work

- See the [milestones](https://github.com/anilgehlotn/ProveFence/milestones)
- Pick a [good first issue](https://github.com/anilgehlotn/ProveFence/labels/good%20first%20issue)
- Read [how to contribute](CONTRIBUTING.md)
- [Report a security problem privately](SECURITY.md)
