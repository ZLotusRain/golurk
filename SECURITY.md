# Security

[English](SECURITY.md) · [简体中文](SECURITY.zh-CN.md)

- Never commit SSH passwords, private keys, jump credentials, API/database keys or literal secret application environments.
- Keep `.local/` private (`0700`) and credential/configuration side files `0600`. Review parent permissions as well as the file itself.
- Keep frozen bundles, full inventories, private receipts and diagnostic logs out of public repositories. Connection digests are not a substitute for protecting the source credentials.
- Default host-key checking remains enabled. Verify SSH host identity before deployment; do not disable it globally to work around an unexpected host.
- Use explicit environment/role scope, review plans, and preserve reservations and original evidence on uncertain results. Do not delete locks or change state directories to bypass admission.
- Custom playbooks can explicitly override check mode. Treat them as trusted executable configuration, not sandboxed input.

Report sensitive issues privately to the maintainer contact listed in `pyproject.toml`. Do not include live credentials, complete private inventories or unredacted receipts in public issues.
