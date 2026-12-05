# OpenAPI contract checks

Run the contract check independently or as part of the standard audit.

```sh
codentum-security scan --tool openapi --target .
```

The checker scans local OpenAPI 3.0 and 3.1 JSON and YAML files named `openapi` or `swagger` with a `.json`, `.yaml`, or `.yml` extension. It reviews the HTTP operations in `paths` and applies the top-level security declaration when an operation has no override. An empty array removes security requirements for that operation. An empty object among alternatives allows anonymous access. [OpenAPI operation security rules](https://spec.openapis.org/oas/v3.1.1.html#operation-object)

| Finding | Review |
| --- | --- |
| `anonymous-operation` | Check that public access is intentional. For a private operation, correct the contract and verify authorization in the service. |
| `invalid-security-requirement` | Check that requirements have a valid shape and name defined security schemes. |

The check works entirely offline. It does not interpret framework authorization, request or response schemas, callbacks, webhooks, or behavior on a live service. It does not resolve path references. Unsupported versions, unreadable or malformed contracts, path references and exceeded coverage limits produce a partial result. YAML support accepts one document, standard JSON-compatible types, and aliases within bounded expansion limits. Duplicate keys, custom tags and merge keys are reported as incomplete coverage.

Coverage is bounded to 64 recognized contracts, 4 MiB per file, 5,000 operations per file and 10,000 reported findings. Reports may contain path templates, so review them before sharing.
