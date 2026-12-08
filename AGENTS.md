# Auth Service Agent Instructions

## 1. Project Overview

**Existing implementation:** Auth Service is a Java microservice for tenant provisioning, tenant-aware authentication, RS256 JWT issuance and validation, refresh-token lifecycle management, membership administration, and JWKS publication. It is not an OAuth2 or OpenID Connect authorization server and does not own consumer business-domain resources.

**Agent rules:** Keep changes within this service and preserve its public HTTP contract unless a behavior change is explicitly approved. Do not infer product features, endpoints, configuration properties, or authorization rules that are not implemented.

## 2. Technology Stack

**Existing implementation:** Java; Spring Boot, Spring MVC and Spring Security; Spring Data JPA; PostgreSQL; Redis; Flyway; JJWT; Springdoc OpenAPI; Actuator, Micrometer, Prometheus, and OpenTelemetry; Maven; Docker Compose; JUnit 5, MockMvc, Mockito, Spring Security Test, and Testcontainers. `pom.xml` is the source of truth for dependency versions and Java compatibility.

**Agent rules:** Prefer capabilities already provided by these dependencies. Do not add a dependency, framework, wrapper, or code generator unless it solves a demonstrated requirement that cannot be met by the current stack.

## 3. Architecture and Package Structure

**Existing implementation:** Production code is under `com.auth.authservice`:

- `controller`: HTTP endpoints and request/response mapping.
- `dto`: request and response payloads with Jakarta Bean Validation.
- `service`: authentication, JWT, refresh-token, membership, blacklist, and metrics workflows.
- `security`: servlet filters, Spring Security handlers, rate limiting, platform administration, and `TenantContext`.
- `repository` and `entity`: JPA access and persistence model.
- `exception`: domain exceptions and centralized Problem Details handling.
- `config`: application, JWT, OpenAPI, and Spring Security configuration.

**Agent rules:** Preserve this layered flow: controller -> service -> repository/entity. Keep HTTP and security filter concerns out of services where an existing component already owns them. Make narrowly scoped changes; do not introduce cross-cutting abstractions without a concrete recurring need.

## 4. Java and Spring Boot Conventions

**Existing implementation:** Constructor injection, `@Service`, `@Component`, `@Configuration`, `@RestController`, `@Valid`, Jakarta validation, `ResponseEntity` for explicit status responses, and `@Transactional` for persistence workflows are used. DTOs are simple classes or records; Lombok is used selectively.

**Agent rules:** Follow the local style of the modified class rather than reformatting unrelated code. Validate HTTP input at controller boundaries. Use transactions where a workflow must keep persistence changes atomic. Do not add session state: security is stateless.

## 5. API Design and HTTP Contracts

**Existing implementation:** Public routes include `/auth/login`, `/auth/refresh`, `/auth/logout`, `/auth/membership-requests`, `/admin/tenants`, `/tenants/membership-requests`, and `/.well-known/jwks.json`. Logout and membership-request approval return `204 No Content`; membership submission returns `202 Accepted`; tenant creation returns `201 Created`.

**Agent rules:** Treat status codes, media types, payload fields, headers, validation behavior, and authentication requirements as compatibility-sensitive. Do not replace existing response bodies with generic wrappers. When changing an endpoint intentionally, update endpoint tests, generated OpenAPI documentation, and technical documentation in the same scoped change.

## 6. Error Handling and Problem Details

**Existing implementation:** `GlobalExceptionHandler` maps MVC and domain failures to RFC 9457 Problem Details. `ProblemDetailFactory` creates problems with `/problems/<kebab-case-code>`, `code`, and optional `fieldErrors`. `ProblemDetailResponseWriter` is used by filters and security handlers to serialize `application/problem+json`.

**Agent rules:** Reuse `ProblemDetailFactory`, `ProblemDetailResponseWriter`, `ProblemDetailAuthenticationEntryPoint`, and `ProblemDetailAccessDeniedHandler`; do not handcraft alternative error JSON. Preserve stable error codes and avoid exposing exception internals, credentials, tokens, private keys, or infrastructure details. Document applicable problem responses in OpenAPI.

## 7. Authentication and Authorization

**Existing implementation:** Passwords use BCrypt. Access tokens are RS256 JWTs with issuer, audience, expiration, `jti`, `tenantId`, and `userId` validation. `JwtAuthenticationFilter` validates tokens, revocation, persisted identity, and current authorities. Tenant membership administration requires `ADMIN` plus the relevant permission. Platform operations use `X-Admin-Token` and `ROLE_PLATFORM_ADMIN`, separately from bearer JWTs.

**Agent rules:** Do not weaken claim validation, persisted-identity checks, authority checks, platform-admin matching, or stateless security. Keep public paths and protected paths aligned with `SecurityConfig`. Preserve `WWW-Authenticate` behavior for authentication challenges.

## 8. Multi-Tenant Isolation

**Existing implementation:** Tenant identity is represented by UUIDs and a unique tenant slug. Users are unique by `(email, tenant_id)`. JWTs carry tenant and user identifiers. `TenantContext` is established and cleared by authentication flows and filters, and membership workflows query by tenant.

**Agent rules:** Every tenant-scoped operation must derive or validate the tenant boundary from trusted authentication context or an established service flow. Never accept a caller-controlled tenant identifier as an authorization substitute. Preserve tenant predicates in repository queries and clear `TenantContext` on all request paths.

## 9. Database and Flyway Migrations

**Existing implementation:** PostgreSQL schema changes live in `src/main/resources/db/migration` as ordered Flyway SQL migrations. JPA uses `ddl-auto: validate`. Applied migrations establish tenants, users, roles, permissions, refresh tokens, and membership requests.

**Agent rules:** Never edit, rename, or reorder an applied migration without an explicitly approved migration strategy. Add a new, forward-only migration for schema or data evolution. Keep entity mappings, repositories, constraints, migration SQL, and integration tests consistent. Do not bypass tenant-related constraints.

## 10. Redis and Token Management

**Existing implementation:** Redis backs access-token blacklisting and distributed rate limiting. Rate limits apply to login, refresh, tenant creation, and membership submission; rejection returns `429` with `Retry-After`, while rate-limit Redis failures fail closed with `503`. Refresh tokens are 32 random bytes encoded as URL-safe Base64, stored only as SHA-256 hashes, valid for seven days, and rotated using a pessimistic database lock. Reuse revokes remaining non-revoked tokens for that user.

**Existing implementation:** Blacklist reads also check legacy Redis keys containing raw access tokens so previously revoked tokens remain blocked until those entries expire. New blacklist entries use hashed keys.

**Agent rules:** Do not create new records containing raw refresh tokens or raw access tokens in persistence or logs. Preserve legacy blacklist reads until their compatibility need is explicitly addressed, along with token rotation, single-use behavior, reuse detection, blacklist TTL behavior, and fail-closed Redis paths. Do not relax proxy trust settings or derive rate-limit identity from untrusted forwarding headers.

## 11. Security Requirements

**Existing implementation:** JWT keys and platform credentials are externalized through environment-backed configuration. RSA keys must be a matching pair with at least 2048 bits. The default proxy policy trusts no forwarding peer. Docker runs the application as a non-root `authservice` user. Request correlation uses `X-Request-Id`.

**Agent rules:** Never commit or print secrets, real tokens, private keys, passwords, or sensitive test fixtures. Do not disable CSRF, token, proxy, rate-limit, or authorization protections beyond the current stateless design. Preserve health, readiness, liveness, metrics, tracing, and correlation behavior unless an approved operational change requires otherwise.

## 12. OpenAPI and Documentation

**Existing implementation:** Springdoc exposes `/v3/api-docs` and Swagger UI. `OpenApiConfig` currently provides service metadata and `bearerAuth` and `platformAdminToken` schemes. `README.md`, `docs/architecture.md`, and `docs/security.md` describe architecture and operational/security behavior.

**Agent rules:** OpenAPI must describe the behavior actually emitted by controllers, filters, and exception handling. Explicitly document statuses, request/response media types, security requirements, relevant Problem Details responses, and response headers such as `Retry-After` where applicable. Keep `expiresIn` documented in seconds and document refresh-token rotation/reuse policy when changing token-facing contracts. Keep technical documentation in English and do not claim a guarantee not covered by code and tests.

## 13. Testing Standards

**Existing implementation:** Unit tests cover JWT, refresh tokens, blacklist, rate limiting, problem details, security handlers, and configuration. Integration tests use MockMvc and Testcontainers with PostgreSQL and Redis; they cover authentication, tenant isolation, proxy behavior, rate limiting, OpenAPI availability, and stateless sessions.

**Agent rules:** Add or update tests for every behavior, security, persistence, HTTP-contract, or documentation-generation change. Prefer focused unit tests for isolated logic and integration tests for filter, database, Redis, and HTTP interactions. For public-contract changes, assert both observed HTTP behavior and the OpenAPI generated at `/v3/api-docs`. Do not say tests passed unless they were executed; report the exact command and result.

## 14. Build and Validation

**Existing implementation:** Maven Wrapper is available. The standard full validation command is `./mvnw clean verify`. GitHub Actions runs Maven verification, CodeQL compilation/analysis, and a Docker image build followed by a high/critical Trivy scan.

**Agent rules:** Run the narrowest relevant check during development and `./mvnw clean verify` when the scope and environment permit. As final checks, run `git status --short`, `git diff --stat`, and `git diff --check`; also review new and untracked files, which ordinary Git diffs omit. State validations not run and why. Do not change CI, Docker, Compose, environment examples, or runtime configuration outside the authorized scope.

## 15. Git and Commit Conventions

**Existing implementation:** Recent commits use Conventional Commit-style prefixes such as `feat:`, `fix:`, `refactor:`, `security:`, `test:`, `docs:`, and `build:`. The workflow publishes version tags beginning with `v`.

**Agent rules:** Keep commits focused and use concise English Conventional Commit messages when a commit is authorized. Inspect the current branch and working tree before changing files and preserve unrelated user changes. Never switch or create branches, merge, rebase, commit, amend, tag, force-push, or push without explicit user authorization.

## 16. Agent Workflow

**Agent rules:** Before editing, inspect the relevant code, tests, configuration, migrations, and documentation. State assumptions and scope. Modify only authorized files, preserve unrelated work, and avoid drive-by refactors. Validate changes proportionally to risk, then report changed files, validation commands and results, limitations, risks, and remaining work. Stop and request direction when a requirement needs a public contract change, security-policy decision, data-migration strategy, external coordination, or expanded scope.

## 17. Language and Communication

Always respond to the user in Brazilian Portuguese (pt-BR).

Write implementation reports, code reviews, diagnostics, technical explanations, and recommendations in pt-BR.

Keep source code, identifiers, comments, technical documentation, API contracts, error messages, logs, and commit messages in English.

Preserve technical terminology when appropriate.
