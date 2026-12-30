# Progress

Updated after every issue. The rules for working on an issue are in [CONTRIBUTING.md](CONTRIBUTING.md), and the design is
in [docs/SPEC.md](docs/SPEC.md).

## What works now

- `provefence --version` prints the version.
- Ruff, mypy and pytest run on your own computer.
- GitHub runs the same checks on every pull request and every push to `main`, on Windows, macOS and Linux.
  It also builds the package, installs it in a clean environment and runs `provefence --version`.
- GitHub checks every locked package for known vulnerabilities on every pull request, every push to `main` and
  once a week.
- The core data models exist: `Subject`, `Action`, `SessionState` and `Decision`. They refuse wrong, missing and
  unknown values.
- `load_policy` checks the text of a YAML policy file and gives it a version. No command uses it yet.
- `decide` answers allow, ask or deny for one action, using fixed code. Nothing calls it yet, so no real action is
  stopped. It reads the session's counts, but nothing sets them yet.
- `taint_by_tool` and `taint_by_user` mark a session that reads outside content. `decide` then asks a person before a
  high-risk action that a rule allows. The proxy and the app do not call them yet.
- A test refuses any import in the core that is not on a short allowed list, and any use of files, the terminal or the
  clock.
- Packages are updated by hand once a month. Dependabot alerts, secret scanning and push protection are on. See
  [SECURITY.md](SECURITY.md#repository-security-settings).

No security feature protects a real agent yet.

## Next issue

[#63 (M1-6)](https://github.com/anilgehlotn/ProveFence/issues/63): let rules require a user role.

## Known problems

- On an Intel Mac the first install is slow and may need Rust and OpenSSL. See the [README](README.md).

## All task issues

Follow each issue's "Depends on" list, because the numbers alone do not give the order.

## v0.1 - Local tool

### M0 Setup

- [x] [#1](https://github.com/anilgehlotn/ProveFence/issues/1) M0-1 Create the Python package and project layout
- [x] [#2](https://github.com/anilgehlotn/ProveFence/issues/2) M0-2 Run formatting, type checks and tests on every pull request
- [x] [#3](https://github.com/anilgehlotn/ProveFence/issues/3) M0-3 Add dependency updates and secret scanning

### M1 Core

- [x] [#4](https://github.com/anilgehlotn/ProveFence/issues/4) M1-1 Add the core data models
- [x] [#5](https://github.com/anilgehlotn/ProveFence/issues/5) M1-2 Load and validate the YAML policy file
- [x] [#6](https://github.com/anilgehlotn/ProveFence/issues/6) M1-3 Implement the policy decision function
- [x] [#7](https://github.com/anilgehlotn/ProveFence/issues/7) M1-4 Require approval after a session reads outside content
- [x] [#8](https://github.com/anilgehlotn/ProveFence/issues/8) M1-5 Test that the core has no network or database code
- [ ] [#63](https://github.com/anilgehlotn/ProveFence/issues/63) M1-6 Let rules require a user role

### M2 Audit

- [ ] [#9](https://github.com/anilgehlotn/ProveFence/issues/9) M2-1 Create the hash-chained audit log
- [ ] [#10](https://github.com/anilgehlotn/ProveFence/issues/10) M2-2 Add log verify and checkpoint commands

### M3 Proxy

- [ ] [#11](https://github.com/anilgehlotn/ProveFence/issues/11) M3-1 Build the MCP proxy over stdio
- [ ] [#12](https://github.com/anilgehlotn/ProveFence/issues/12) M3-2 Filter tools and enforce policy on every call
- [ ] [#13](https://github.com/anilgehlotn/ProveFence/issues/13) M3-3 Disable tools that change after approval
- [ ] [#14](https://github.com/anilgehlotn/ProveFence/issues/14) M3-4 Support streamable HTTP and safe credentials

### M4 Approval

- [ ] [#15](https://github.com/anilgehlotn/ProveFence/issues/15) M4-1 Add terminal approval for risky actions

### M5 Weak agent

- [ ] [#16](https://github.com/anilgehlotn/ProveFence/issues/16) M5-1 Create a deliberately weak demo agent

### M6 Attack runner

- [ ] [#17](https://github.com/anilgehlotn/ProveFence/issues/17) M6-1 Define and validate the attack test format
- [ ] [#18](https://github.com/anilgehlotn/ProveFence/issues/18) M6-2 Run tests and judge the results
- [ ] [#19](https://github.com/anilgehlotn/ProveFence/issues/19) M6-3 Write 12 direct-instruction attacks
- [ ] [#20](https://github.com/anilgehlotn/ProveFence/issues/20) M6-4 Write 18 hidden-instruction attacks
- [ ] [#21](https://github.com/anilgehlotn/ProveFence/issues/21) M6-5 Write 12 tool-misuse attacks
- [ ] [#22](https://github.com/anilgehlotn/ProveFence/issues/22) M6-6 Write 8 encoded, Hindi and Hinglish attacks
- [ ] [#23](https://github.com/anilgehlotn/ProveFence/issues/23) M6-7 Write 20 normal requests

### M7 Fix and prove

- [ ] [#24](https://github.com/anilgehlotn/ProveFence/issues/24) M7-1 Draft the smallest rule that stops an attack
- [ ] [#25](https://github.com/anilgehlotn/ProveFence/issues/25) M7-2 Prove a rule and apply it after approval

### M8 Release

- [ ] [#26](https://github.com/anilgehlotn/ProveFence/issues/26) M8-1 Finish the command-line experience
- [ ] [#27](https://github.com/anilgehlotn/ProveFence/issues/27) M8-2 Write the README and five-minute guides
- [ ] [#28](https://github.com/anilgehlotn/ProveFence/issues/28) M8-3 Publish a signed v0.1 release
- [ ] [#29](https://github.com/anilgehlotn/ProveFence/issues/29) M8-4 Test v0.1 with 10 outside developers

## v0.5 - Proof and inspection

- [ ] [#30](https://github.com/anilgehlotn/ProveFence/issues/30) P5-1 Normalize text and detect injection patterns
- [ ] [#31](https://github.com/anilgehlotn/ProveFence/issues/31) P5-2 Choose and add a local injection classifier
- [ ] [#32](https://github.com/anilgehlotn/ProveFence/issues/32) P5-3 Detect and hide personal data and secrets
- [ ] [#33](https://github.com/anilgehlotn/ProveFence/issues/33) P5-4 Verify SQL and shell commands before they run
- [ ] [#34](https://github.com/anilgehlotn/ProveFence/issues/34) P5-5 Stop runaway agents with a circuit breaker
- [ ] [#35](https://github.com/anilgehlotn/ProveFence/issues/35) P5-6 Create the ProveFence GitHub Action
- [ ] [#36](https://github.com/anilgehlotn/ProveFence/issues/36) P5-7 Grow the test set to 500 attacks and 200 normal cases

## v1.0 - Company platform

- [ ] [#37](https://github.com/anilgehlotn/ProveFence/issues/37) P10-1 Create company accounts with database isolation
- [ ] [#38](https://github.com/anilgehlotn/ProveFence/issues/38) P10-2 Build the server APIs and login
- [ ] [#39](https://github.com/anilgehlotn/ProveFence/issues/39) P10-3 Build the company dashboard
- [ ] [#40](https://github.com/anilgehlotn/ProveFence/issues/40) P10-4 Add policy versions, simulation and rollback
- [ ] [#41](https://github.com/anilgehlotn/ProveFence/issues/41) P10-5 Pass the production-readiness checklist
- [ ] [#42](https://github.com/anilgehlotn/ProveFence/issues/42) P10-6 Complete three company pilots

## v1.5 - Safe workspace

- [ ] [#43](https://github.com/anilgehlotn/ProveFence/issues/43) P15-1 Epic: run agent code in a locked sandbox
- [ ] [#44](https://github.com/anilgehlotn/ProveFence/issues/44) P15-2 Epic: enforce document access during search

## v2.0 - Enterprise

- [ ] [#45](https://github.com/anilgehlotn/ProveFence/issues/45) P20-1 Epic: scan MCP servers, skills and plugins
- [ ] [#46](https://github.com/anilgehlotn/ProveFence/issues/46) P20-2 Epic: detect unapproved AI services
- [ ] [#47](https://github.com/anilgehlotn/ProveFence/issues/47) P20-3 Epic: map controls to NIST AI RMF and the EU AI Act
- [ ] [#48](https://github.com/anilgehlotn/ProveFence/issues/48) P20-4 Epic: add single sign-on
