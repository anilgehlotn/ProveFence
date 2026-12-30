# ProveFence technology guide

Every technology in the project: what it is, why we use it and when to add it. The design is in
[SPEC.md](SPEC.md) and the reasons for past choices are in [DECISIONS.md](DECISIONS.md).

**Version numbers** were read from PyPI and npm on 29 December 2026. For tools already installed, `uv.lock` holds the exact versions in use. For later tools, check the current release before adding them.

## 1. The short answer

Start with a small set. Add the rest only when its version begins.

| Version | Technology to add |
|---|---|
| **0.1 Free local tool** | Python, Pydantic, Typer, Rich, MCP SDK, PyYAML, SQLite, pytest, Git, GitHub Actions |
| **0.5 Proof** | Presidio, local classifier with ONNX Runtime, SQLGlot, cryptography |
| **1.0 Company platform** | FastAPI, PostgreSQL, SQLAlchemy, Redis, React, TypeScript, Docker, OpenTelemetry |
| **1.5 Workspace** | gVisor, pgvector, object storage |
| **2.0 Enterprise** | Kubernetes, single sign-on, vulnerability data, log collectors |

## 2. How the pieces work together

```text
 Browser: React + TypeScript
            |
            v
 FastAPI (Python) ----> Policy engine (our own code)
   |        |                    |
   |        |                    v
   |        |            MCP SDK ----> Company tools
   |        |
   |        +-----> Presidio + ONNX classifier  (checks text)
   |        +-----> HTTPX ----> AI model providers
   |
   +--> PostgreSQL  permanent data: rules, approvals, log
   +--> Redis       fast counters: limits, sessions, jobs
   +--> gVisor      locked box for AI-written code
   +--> OpenTelemetry --> Prometheus + Grafana  (health and speed)
```

A simple comparison with an office: **FastAPI** is the reception desk, the **policy engine** is the rule book, **PostgreSQL** is the record room, **Redis** is the whiteboard for live counts, **gVisor** is the locked room and **React** is the screen people use.

## 3. Version 0.1: free local tool

| Technology | What it is | Why we use it | Latest | License |
|---|---|---|---|---|
| Python | Programming language | Most AI libraries support it; use 3.12 as the base | 3.12 series | PSF |
| Pydantic | Checks the shape of data | Rejects wrong or extra values early | 2.14.4 | MIT |
| Typer | Builds terminal commands | Simple commands with help text | 0.30.3 | MIT |
| Rich | Better terminal display | Clear tables and colors | 15.0.0 | MIT |
| MCP Python SDK | Connects agents and tools | Official base for our proxy | 2.4.1 | MIT |
| PyYAML | Reads YAML files | Rules stay easy to read; use `safe_load` only | 6.0.5 | MIT |
| HTTPX | Makes web requests | Calls models and HTTP agents | 0.29.0 | BSD-3-Clause |
| SQLite | Database in one file | Nothing to install or manage | Included with Python | Public domain |

Python's built-in `hashlib` and `hmac` handle the log hashes, so version 0.1 does not use `cryptography` directly. It is still installed, because the MCP SDK needs it. Do not write your own encryption.

### Developer tools

| Technology | Use | Latest | License |
|---|---|---|---|
| uv | Installs Python and packages, locks versions and checks them for known vulnerabilities | 0.11.30 | MIT or Apache-2.0 |
| Git and GitHub | Save code history, publish and accept contributions | Current | Service and GPL tool |
| pytest | Runs tests | 9.2.0 | MIT |
| Hypothesis | Tries thousands of unusual inputs | 6.179.0 | MPL-2.0 |
| Ruff | Formats code and finds mistakes | 0.17.8 | MIT |
| mypy | Checks data types | 2.5.0 | MIT |
| types-PyYAML | Tells mypy the types in PyYAML | 6.0.12.20261220 | Apache-2.0 |
| GitHub Actions | Runs all checks on every change | Current | Service |
| Dependabot alerts | Warn about packages with known vulnerabilities | Current | Service |

## 4. Version 0.5: inspection and proof

| Technology | What it is | Why we use it | Latest | License |
|---|---|---|---|---|
| Presidio Analyzer | Finds personal data | Good base; we add Indian ID and phone rules | 2.2.366 | MIT |
| ONNX Runtime | Runs small AI models quickly | Scores injection risk on a normal CPU | 1.32.0 | MIT |
| Transformers | Prepares and trains models | Used to train or convert the classifier, not in the live service | 5.27.1 | Apache-2.0 |
| SQLGlot | Reads SQL structure | Checks the real command, not just words | 30.41.0 | MIT |
| cryptography | Encryption library | Protects keys and token maps | 51.0.1 | Apache-2.0 or BSD |

**Choosing the injection classifier.** Compare at least two models on our own attack and normal cases, including Hindi and Hinglish. Check wrong blocks as well as missed attacks. Also check each model's license, because it can differ from the library's license.

**Optional comparison tool:** Promptfoo 0.128.0, MIT. It can run red-team tests, so use it to compare results. Do not make it a required part.

## 5. Version 1.0: company platform

### Server and data

| Technology | What it is | Why we use it | Latest | License |
|---|---|---|---|---|
| FastAPI | Builds web APIs in Python | Fast to develop and shares our data models | 0.170.1 | MIT |
| Uvicorn | Runs the FastAPI service | Standard server for it | 0.58.0 | BSD-3-Clause |
| PostgreSQL | Main database | Reliable; row-level security separates companies | Supported stable release | PostgreSQL |
| SQLAlchemy | Connects Python to the database | Safe queries and clear models | 2.1.10 | MIT |
| Alembic | Changes database structure safely | Every change is recorded | 1.20.1 | MIT |
| psycopg | PostgreSQL connector | Needed by SQLAlchemy | 3.3.11 | LGPL-3.0 |
| Redis client | Connects to fast storage | Limits, sessions and background jobs | 8.2.1 | MIT |

The Redis **server** has a different license from its Python client. Valkey is a compatible open-source alternative. Check the server license before you choose.

### Dashboard

| Technology | What it is | Why we use it | Latest | License |
|---|---|---|---|---|
| React | Builds screens from parts | Common skill with many libraries | 19.3.1 | MIT |
| TypeScript | JavaScript with type checks | Finds mistakes before release | 7.1.2 | Apache-2.0 |
| Vite | Runs and builds the web app | Fast and simple | 8.4.6 | MIT |
| Tailwind CSS | Styling system | Consistent design with little custom CSS | 4.3.5 | MIT |
| TanStack Query | Loads and refreshes data | Handles loading, errors and retries | 5.109.0 | MIT |
| Playwright | Tests the site in a browser | Checks login and approvals like a person | 1.66.1 | Apache-2.0 |

### Running and watching the system

| Technology | What it does | Why we use it |
|---|---|---|
| Docker | Packs the app so it runs the same everywhere | Easy private installation |
| Docker Compose | Starts all parts with one command | Enough for a small company |
| OpenTelemetry SDK 1.46.2 | Records speed and errors for each request | Works with many monitoring tools |
| Prometheus | Stores measurements | Alerts when limits are passed |
| Grafana | Shows charts and alerts | One view of system health |
| Caddy or Nginx | Handles HTTPS | Encrypts traffic |

Never send prompts, passwords or personal data to monitoring.

## 6. Versions 1.5 and 2.0

| Technology | What it does | When needed |
|---|---|---|
| gVisor | Adds protection between AI-written code and the server | 1.5, code sandbox |
| Firecracker | Gives each job a tiny virtual machine | Only for higher-risk customers |
| pgvector client 0.5.1 | Searches documents by meaning inside PostgreSQL | 1.5, document search |
| S3-compatible storage | Stores files and write-once log checkpoints | 1.5; checkpoints from 1.0 |
| Kubernetes | Runs many copies across many servers | When Compose is no longer enough |
| Keycloak or a hosted login service | Single sign-on | 2.0, when a customer requires it |
| Open Policy Agent | Standard policy engine | Optional, if large customers request it |
| OSV vulnerability database | Lists known problems in open-source packages | 2.0, supply-chain scanner. `uv audit` already uses it in CI |
| Sigstore | Signs releases so users can verify them | From the first public release |

## 7. AI models

ProveFence does not need its own large model. It works with the model the company already uses.

| Need | Choice |
|---|---|
| Customer's main AI | Any provider, through a small adapter |
| Injection scoring | Small local model, so text does not leave the server |
| Unclear red-team results | An LLM can suggest a judgment, and a person confirms it |
| Allow or deny decision | **Never an AI model.** Always fixed policy code |

LiteLLM 1.115.1 is a ready-made adapter for many providers. It saves work but adds a large dependency to a security product. Start with small adapters for two providers, and consider LiteLLM when customers need more.

## 8. Important choices

| Question | Choice | Reason |
|---|---|---|
| Python, Go or Rust? | Python first | Best AI library support. Rewrite only a measured slow part |
| One service or many? | One well-organized service | Easier to secure and run. Only the sandbox is separate at first |
| Own policy engine or OPA? | Small own engine | Easier for beginners and works offline |
| SQLite or PostgreSQL? | Both | SQLite for one person, PostgreSQL for companies |
| Docker alone for unsafe code? | No | It shares the server kernel, so add gVisor |
| Blockchain for logs? | No | A hash chain with outside checkpoints does the job |

## 9. What you need to begin

### Computer

- A normal laptop with Windows, Mac or Linux.
- 8 GB memory works for version 0.1. Use 16 GB for Docker and the dashboard.
- No graphics card is needed at first.
- On Windows, use WSL 2 for Docker work.

### Accounts

| Account | Needed when |
|---|---|
| GitHub | From the first day |
| One AI provider API key, with a low spending limit | M5, demo agent |
| PyPI | First public release |
| Cloud provider and domain | 1.0, hosted platform |

### First setup

Install [Git](https://git-scm.com) and [uv](https://docs.astral.sh/uv/getting-started/installation/), then run:

```bash
git clone https://github.com/anilgehlotn/ProveFence.git
cd ProveFence
uv sync
uv run provefence --version
```

uv installs Python 3.12 and the exact versions in `uv.lock`. Add a library with `uv add`, never by hand.

## 10. Review and useful skills

A skilled person must review the policy engine, proxy, encryption, company separation and sandbox. An outside security tester must check the platform before it holds real customer data.

### Useful skills

1. Python basics, Git and the terminal
2. How agents and MCP tools work
3. Prompt injection and least privilege
4. Testing with pytest
5. FastAPI and PostgreSQL
6. Docker
7. React and TypeScript

## 11. Safety rules for libraries

- Install only packages the current version needs.
- Check the exact spelling, publisher and license before adding one.
- Lock versions and hashes. Scan them on every pull request.
- Wait for review before accepting a major update.
- Keep a software parts list with every release.
- Ask a lawyer to review licenses before any commercial use. Pay special attention to LGPL, MPL and model licenses.

## 12. Glossary

| Word | Simple meaning |
|---|---|
| API | A way for two programs to talk |
| Backend | The server part that users do not see |
| Frontend | The screens that users see |
| Container | A package that holds an app and everything it needs |
| Hash | A short fingerprint of some data |
| Encryption | Locking data so only a key can open it |
| Library | Ready-made code that we reuse |
| License | The legal terms for using code |
| Open source | Code that anyone can read and use under its license |
| CI/CD | Automatic checking and release of code |
