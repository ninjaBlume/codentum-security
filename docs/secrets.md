# Credential exposure checks

From the root of the checkout, use the two checks together:

```sh
codentum-security scan --target . --tool gitleaks
codentum-security scan --target . --tool gitleaks-history
```

The first command scans working files. The second analyzes commit patches reachable from local refs, including revisions that no longer appear in working files. The history check is available only when selected explicitly and uses local Git objects. It blocks lazy fetching and Git transports, does not rewrite history, and marks shallow checkouts as partial. Current support assumes the checkout has its own `.git` directory. Scan submodules independently.

Reports contain rule and location metadata. For historical hits, this includes a validated commit identifier when Gitleaks supplies it. Credential values and matched lines are excluded from the report. Treat a confirmed exposure as urgent. Revoke or rotate the credential through its issuer and review access logs. Removing the value from Git does not revoke it.

The scan uses patterns. A hit may be harmless sample data, and no finding does not establish that credentials are absent. Unreachable objects, commit messages, remote forks, build artifacts and logs outside the checkout need separate review. The tool does not validate whether a discovered credential works.

[Gitleaks history scanning reference](https://github.com/gitleaks/gitleaks#git)
