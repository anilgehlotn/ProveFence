# Security policy

ProveFence is in early development. Do not use it to protect real customer data yet.

## Report a problem

Do not open a public issue. Use
[private vulnerability reporting](https://github.com/anilgehlotn/ProveFence/security/advisories/new)
and include:

- the version or commit
- steps to repeat the problem using fake data
- the possible impact

Please allow time for a fix before you publish details.

## Test safely

Test only systems that you own or have permission to test.

## Repository security settings

| Setting | State | What it does |
|---|---|---|
| `Protect main` ruleset | On | Changes to `main` need a pull request, three passing `Checks` results and a passing `Audit dependencies` result. Force pushes and deletion are blocked. Nobody can bypass it |
| Secret scanning | On | Looks for known kinds of keys and passwords in the repository |
| Push protection | On | Refuses a push that contains a secret it recognizes |
| Private vulnerability reporting | On | Lets people report a problem privately |
| Dependabot alerts | On | Warns the maintainer about packages with known vulnerabilities |
| Dependabot security updates | Off | Would open extra pull requests. The alerts and the audit already give the warning |
| Dependabot version updates | Weekly | Set in [dependabot.yml](.github/dependabot.yml). Its pull requests are reminders and [should not be merged](CONTRIBUTING.md#dependency-updates) |
| Dependency audit | Every pull request, every push to `main`, and weekly | Set in [audit.yml](.github/workflows/audit.yml). Fails if a locked package has a known vulnerability. Must pass before merging |

Secret scanning does not recognize every secret. Never test it with a real one. If a secret is ever
committed, cancel it with the service that issued it first, because deleting the commit is not enough.

### When a vulnerability has no fix yet

1. Open an issue with the vulnerability ID, the package, and whether ProveFence uses the affected part. If it
   puts ProveFence users at risk, use a private report instead.
2. Decide whether to remove the package or accept the risk for now. The maintainer makes this choice.
3. To accept it, add the ID to `pyproject.toml` in a pull request, with the reason, date and issue number:

   ```toml
   [tool.uv.audit]
   ignore-until-fixed = [
       "PYSEC-0000-0000",  # No fix yet, does not affect us. 2026-12-29, issue #99
   ]
   ```

The audit fails again as soon as a fixed version is published. Then update the package and remove the line. Do
not use the `ignore` setting, because it hides a problem even after a fix exists.

### If the weekly audit stops

GitHub switches off scheduled workflows in a public repository after 60 days without repository activity. To
turn the audit back on, open the **Actions** tab, choose **Audit** on the left and select **Enable workflow**.
You can also run:

```bash
gh workflow enable audit.yml
```

See the [GitHub documentation](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/disable-and-enable-workflows).
