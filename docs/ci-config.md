# GitHub Actions configuration checks

The default audit reviews local workflows when they are present. To run just this check:

```sh
codentum-security scan --tool ci-config --target .
```

| Finding | Review |
| --- | --- |
| Broad token permissions | Replace `write-all` with the scopes that each job requires. An explicit job policy overrides the workflow policy. |
| Implicit token permissions | Check the organization and repository defaults. Declare the permissions required by the workflow. |
| Mutable action reference | Verify and pin the action or reusable workflow to a full commit hash. For container actions, use an immutable image digest. A reviewed workflow dependency lockfile can protect references as well. |
| Inherited secrets | Review the called workflow and pass only the secrets it needs. |
| Privileged pull request trigger | Review the inputs and privileges of jobs using `pull_request_target`. Keep untrusted inputs separate from privileged tasks. |

The scanner reads local `.github/workflows/*.yml` and `.yaml` files and reports the affected file and job where available. It does not contact GitHub, execute jobs, resolve reusable workflows, verify dependency lockfiles or infer effective settings in GitHub. Malformed and unsupported workflow files produce partial coverage. Findings describe configuration risks and require context.

[GitHub secure use reference](https://docs.github.com/en/actions/reference/security/secure-use) · [GitHub workflow permissions](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#permissions)
