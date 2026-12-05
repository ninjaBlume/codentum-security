# Manual review checklist

Use only applicable checks, follow entry points to data sinks and cite locations. A frontend control is not server authorization. Do not infer a vulnerability merely from a keyword match.

- Establish trust boundaries, authentication, tenant selection, roles, entry points, and data flows. Map tenant-owned resources and routes to authorization checks and database queries.
- Laravel: route middleware and auth guards, policies/gates, implicit and explicit model binding, tenant-scoped Eloquent queries, mass assignment, jobs, queued exports, storage paths and signed URLs; verify ownership checks on create/read/update/delete, bulk operations and relationships.
- Node/API: Express/Nest middleware order, JWT signature and algorithm/audience/issuer/expiry verification, tenant resolution from verified identity, object- and function-level authorization, pagination/search/export and background jobs, GraphQL/resolvers, WebSocket channels, webhooks and rate limits. Avoid trusting request-provided tenant IDs or role claims without server verification.
- React: unsafe HTML rendering, URL navigation, token storage and exposure, secret material in bundles, client/server trust boundaries, CORS/CSRF assumptions and error leakage.
- Cross-cutting: injection (SQL, shell, template, path traversal, SSRF), file upload and deserialization, secrets, crypto, password/reset/session handling, CORS/CSRF, headers, logging and PII, CI permissions, and dependency findings.
- Tenant test design: for each relevant endpoint, compare anonymous, same-tenant authorized, same-tenant low-privilege, other-tenant, and administrator cases. Include ID substitution, nested resources, list/search/count/export, bulk mutation, cache keys and asynchronous jobs. Describe safe tests; do not execute against a live service without separate authorization.
- Record scope and evidence, observed control and missing verification, affected paths, prerequisite, impact, confidence, remediation, and false-positive/coverage limits. Never call a hypothesis confirmed without concrete evidence.
