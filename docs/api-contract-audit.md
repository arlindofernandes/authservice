# API Contract Audit Baseline

## Scope and evidence

- Revision: `9ffd36a89f2e5f4dd7e798839fc0146e03bf5424`, branch `multi-tenant-auth`; tracked production source had no local changes at inspection time.
- **Static** means source inspection, not an observed HTTP response. **HTTP** means an assertion passed during the integration test run. **OpenAPI** means inspection of the generated `/v3/api-docs` response. Absence of an HTTP label is not evidence that a case was exercised.
- A temporary copy of the revision's `pom.xml`, Maven wrapper and `src` was used. The existing OpenAPI availability test was instrumented in that copy only to save its response under `/tmp/auth-audit-LazrCz/openapi.json`; production code was unchanged. `./mvnw -Dtest=AuthenticationIntegrationTest test` passed: 18 tests, 0 failures, 0 errors, 0 skipped. MockMvc ran the application with the `test` profile, PostgreSQL and Redis Testcontainers.
- The generated OpenAPI is version 3.1.0. The test context also exposes `/api/admin` and `/api/user` from `src/test/.../TestAuthorizationController`; these are test fixtures, not production API endpoints. Operational Actuator and Springdoc endpoints are outside the controller API matrix below. The generated JSON is not a versioned artifact.

## Request and response schemas

Static validation and generated OpenAPI agree that request bodies are JSON and require these fields:

| Schema | Fields |
| --- | --- |
| `LoginRequest` | `tenantSlug`, `email`, `password`: nonblank; email format validated |
| `RefreshRequest` | `refreshToken`: nonblank |
| `MembershipRequestCreateRequest` | `tenantSlug`, `email`, `password`: nonblank; valid email; password minimum 6 characters |
| `RegisterRequest` | `tenantName`, `email`, `password`: nonblank; valid email; password minimum 6 characters |

Static: `AuthResponse` has `accessToken`, `refreshToken`, `tokenType`, and integer `expiresIn`; the service supplies `Bearer` and converts configured JWT expiration from milliseconds to seconds using integer division. OpenAPI lists all four properties but has no `required` list or `expiresIn` unit. The constructor does not enforce non-null strings, so a general non-null guarantee has not been established. `MembershipRequestResponse` contains UUID `id`, `email`, and timestamp `requestedAt`. JWKS returns an object containing a `keys` array with public RSA key material. OpenAPI models it only as an object with arbitrary properties.

## Endpoint matrix

The success behavior and applicability of errors below are **static** unless marked **HTTP**. JSON responses are the normal representation; OpenAPI declares `*/*` for successful responses with bodies rather than identifying `application/json`. Error responses use `application/problem+json` through the existing handlers. The OpenAPI capture declares no error responses for these operations. Unexpected failures can map to `500 internal-error`; framework-level errors may map to `http-error` and are not exhaustively enumerated here.

| Method and path | Authentication / authorization | Request | Success and observed OpenAPI | Applicable errors and rate limit |
| --- | --- | --- | --- | --- |
| POST `/auth/login` | Public | `LoginRequest` | `200 AuthResponse`; OpenAPI `200` (**HTTP** success) | `400 validation-error` / `invalid-request`; `401 invalid-credentials`; `429 rate-limit-exceeded`; `503 rate-limit-service-unavailable`. 5 requests/minute per client address. |
| POST `/auth/refresh` | Public | `RefreshRequest` | `200 AuthResponse`; OpenAPI `200` (**HTTP**) | `400 validation-error` / `invalid-request`; `401 invalid-refresh-token`; `429 rate-limit-exceeded`; `503 rate-limit-service-unavailable`. 10/minute per client address. |
| POST `/auth/membership-requests` | Public | `MembershipRequestCreateRequest` | `202 MembershipRequestResponse` (**HTTP**); OpenAPI incorrectly says `200` | `400 validation-error` / `invalid-request`; `401 invalid-credentials` for an unknown tenant; `409 email-already-registered`, `membership-request-already-exists`, or `resource-conflict` for known database uniqueness conflicts; `429 rate-limit-exceeded`; `503 rate-limit-service-unavailable`. 3/hour per client address. |
| POST `/auth/logout` | Bearer JWT; authenticated | `RefreshRequest` | `204`, no body (**HTTP**); OpenAPI incorrectly says `200` | `400 validation-error` / `invalid-request`; `401 unauthorized`, `invalid-token`, `invalid-refresh-token`, or `invalid-credentials`; `503 authentication-service-unavailable` during blacklist validation. No endpoint-specific rate limit. |
| POST `/admin/tenants` | `X-Admin-Token`; `PLATFORM_ADMIN` | `RegisterRequest` | `201 AuthResponse`; OpenAPI `201` (**HTTP**) | `400 validation-error` / `invalid-request`; `401 invalid-platform-admin-token`; `403 access-denied`; `409 tenant-already-exists` or `resource-conflict`; `429 rate-limit-exceeded`; `503 rate-limit-service-unavailable`. 3/hour per client address. |
| GET `/tenants/membership-requests` | Bearer JWT; `ADMIN` and `MEMBERSHIP_REQUEST_READ` | None | `200` JSON array of `MembershipRequestResponse`; OpenAPI `200` (**HTTP**) | `401 unauthorized` / `invalid-token`; `403 access-denied`; `503 authentication-service-unavailable`. No endpoint-specific rate limit. |
| POST `/tenants/membership-requests/{requestId}/approve` | Bearer JWT; `ADMIN` and `MEMBERSHIP_REQUEST_APPROVE` | UUID path parameter `requestId`; no body | `204`, no body (**HTTP**); OpenAPI incorrectly says `200` | `400 invalid-request` for malformed UUID; `401 unauthorized` / `invalid-token`; `403 access-denied`; `404 membership-request-not-found`; `409 email-already-registered` / `resource-conflict`; `503 authentication-service-unavailable`. No endpoint-specific rate limit. |
| GET `/.well-known/jwks.json` | Public | None | `200` JSON JWKS object; OpenAPI `200`, generic object (**HTTP** confirms RSA key type) | No endpoint-specific domain error or rate limit identified; unexpected errors are possible. |

Security filters can process a supplied invalid bearer token before a public controller; consequently a request carrying one can receive `401 invalid-token` or, on blacklist dependency failure, `503 authentication-service-unavailable`. The listed errors describe code paths, not a claim that all combinations were exercised over HTTP.

## Cross-cutting contract findings

- **Static:** `ProblemDetailFactory` creates `type` as `/problems/<code>`, `title`, `status`, `detail`, `instance`, and kebab-case `code`; `fieldErrors` is included only when nonempty. `GlobalExceptionHandler` and security filters use the central factory and writer. **OpenAPI:** no Problem Details schema, extension properties, or `application/problem+json` responses are declared.
- **Static:** rate-limit rejection supplies `Retry-After` as the full configured window in seconds, not the remaining time. **HTTP:** the login limit test asserts `429` and `Retry-After: 60`. **OpenAPI:** neither `429` nor the header is declared.
- **Static:** the request correlation filter returns `X-Request-Id`; bearer challenges may carry `WWW-Authenticate: Bearer`, while platform-admin authentication failures carry `WWW-Authenticate: AdminToken`. **OpenAPI:** these response headers are not declared.
- **Static:** successful refresh marks the submitted token used and revoked and issues a replacement; tokens expire after seven days. Reuse of a used or revoked token revokes the user's remaining non-revoked refresh tokens. A row lock protects rotation. **HTTP:** the integration test verifies a new token is issued and old/revoked tokens are rejected; it does not independently prove every active session is revoked on reuse. **OpenAPI:** the refresh summary mentions rotation but omits the single-use, reuse and expiration policy.
- **OpenAPI:** `bearerAuth` is HTTP bearer JWT and `platformAdminToken` is the `X-Admin-Token` header. They are attached to logout and membership administration, and tenant creation, respectively, matching the main authentication mechanisms in source. Role and permission requirements are not described in those operations. Public operations have no security requirement.
- **HTTP:** integration tests assert membership submission `202`, approval and logout `204`, cross-tenant approval `404`, duplicate membership `409`, and bearer authorization failure `403`. These observations do not establish exhaustive contract coverage or content negotiation behavior.

## Remaining verification

No exhaustive HTTP tests were run for every error, media type, response header, request schema, or JWT/filter interaction. The captured OpenAPI was produced in a test context and includes test-only controllers; production deployment output and alternate profiles were not captured. The full Maven suite was not run. No existing API behavior or generated contract was changed by this audit.
