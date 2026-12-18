# Security

## 1. Security Overview

Auth Service implements stateless authentication and tenant-aware authorization using Spring Security, asymmetric JWT signatures, and dedicated security mechanisms for credential protection, token lifecycle management, and access control.

The security model includes:

- BCrypt password hashing.
- RS256-signed JWT access tokens.
- Public key distribution through JWKS.
- Refresh token rotation and reuse detection.
- Redis-based access token revocation using SHA-256 hashes.
- Role-Based Access Control (RBAC) with roles and permissions.
- Tenant-scoped identity isolation.
- Independent platform administrator authentication.
- Distributed rate limiting.
- Fail-closed enforcement of Redis-dependent security controls.
- Trusted proxy configuration.
- Externalized security credentials.
- RFC 9457 Problem Details for security error responses.

HTTP security is stateless, while PostgreSQL maintains persistent identity, authorization, and refresh token data. Redis maintains temporary security state for access token revocation and rate limiting.

## 2. Authentication

Auth Service supports two independent authentication mechanisms: tenant authentication and platform administrator authentication.

| Mechanism | Credential | Scope |
|---|---|---|
| Tenant authentication | Tenant slug, email, and password | Tenant users and administrators |
| Platform authentication | `X-Admin-Token` | Platform administration |

Tenant authentication resolves the tenant using `tenantSlug` before validating user credentials. Successful login issues an access token and a refresh token.

Subsequent protected tenant requests are authenticated using the access token provided through the following HTTP header:

```http
Authorization: Bearer <access_token>
```

Refresh tokens are used to obtain a new token pair without resubmitting user credentials.

Spring Security manages the authentication context and enforces access restrictions before protected operations execute.

The application uses `SessionCreationPolicy.STATELESS`, without relying on HTTP sessions to maintain the security context. CSRF protection is disabled for the current header-based authentication model.

### 2.1. Public Endpoints

The following API endpoints are accessible without prior authentication.

| Method | Endpoint |
|---|---|
| POST | `/auth/login` |
| POST | `/auth/refresh` |
| POST | `/auth/membership-requests` |
| GET | `/.well-known/jwks.json` |

The following documentation and health endpoint paths are also publicly accessible:

- `/swagger-ui.html`
- `/swagger-ui/**`
- `/v3/api-docs/**`
- `/actuator/health/**`

Public endpoints remain subject to applicable request validation and rate-limiting policies.

When a Bearer token is supplied, JWT validation and revocation checks may still be performed, even for publicly accessible endpoints.

### 2.2. Protected Endpoints

Protected tenant operations require a valid, non-revoked access token and the authorities defined by their access policies.

Platform administration endpoints require the dedicated `X-Admin-Token` credential and the `ROLE_PLATFORM_ADMIN` authority.

Tenant access tokens do not grant platform-level privileges.

## 3. Password Security

User passwords are hashed using BCrypt through Spring Security's `BCryptPasswordEncoder`.

Password hashing is applied during:

- Initial tenant administrator creation.
- Membership request submission.

Pending membership requests store the BCrypt password hash. Upon approval, the existing hash is transferred to the newly created user without requiring the original password or rehashing.

During login, Spring Security verifies the supplied password against the persisted BCrypt hash.

Plaintext passwords must not be stored in persistent storage, application logs, or monitoring systems.

## 4. JWT Access Tokens

Access tokens are signed using RS256, an asymmetric signature algorithm based on RSA and SHA-256.

The private key is used to sign access tokens, while the corresponding public key enables independent signature verification.

### 4.1. Token Header

| Field | Description |
|---|---|
| `alg` | Signing algorithm (`RS256`) |
| `kid` | Identifier of the signing key |

The `kid` header allows consumer services to identify the corresponding public key in the published JWKS.

Auth Service validates access tokens using its configured public key.

### 4.2. Token Claims

| Claim | Description |
|---|---|
| `iss` | Configured token issuer |
| `aud` | Configured token audience |
| `sub` | Authenticated user email |
| `jti` | Unique token identifier |
| `iat` | Token issuance timestamp |
| `exp` | Token expiration timestamp |
| `tenantId` | Tenant identifier |
| `userId` | User identifier |
| `roles` | Array of assigned role names |
| `permissions` | Array of granted permission names |

Both `tenantId` and `userId` are represented as UUID strings.

Authorization claims represent the user's assigned authorities at token issuance time.

JWT payloads are signed but not encrypted. Passwords, private keys, and other secrets must not be included in token claims.

### 4.3. Token Validation

Access token validation includes:

- Cryptographic signature verification.
- RS256 algorithm enforcement.
- Issuer validation.
- Audience validation.
- Expiration validation.
- Required non-blank subject and token identifier validation.
- Tenant and user UUID validation.

After signature and claim validation, Auth Service checks the access token blacklist and retrieves the persisted user identity within the corresponding tenant.

The persisted identity must match the `userId`, `tenantId`, and subject associated with the token.

User account status is verified, and current user authorities are retrieved from persistent storage before establishing JWT-based authentication.

### 4.4. Token Expiration

Access token lifetime is configured through `JWT_EXPIRATION`, expressed as a positive integer in milliseconds.

The authentication response exposes the configured lifetime in whole seconds through the `expiresIn` field.

The value is calculated using integer division:

```text
expiresIn = JWT_EXPIRATION / 1000
```

## 5. Key Management and JWKS

### 5.1. RSA Key Pair

Auth Service requires a configured RSA key pair with a minimum key size of 2048 bits.

| Key | Format | Purpose |
|---|---|---|
| Private key | Base64-encoded PKCS#8 | Token signing |
| Public key | Base64-encoded X.509 SubjectPublicKeyInfo | Signature verification |

During initialization, the application validates the key formats, minimum key size, and correspondence between the private and public keys.

Key pair validation is performed by signing and verifying a test message.

Private signing material must remain restricted to Auth Service.

### 5.2. Public Key Distribution

The public key is exposed through the following endpoint:

```http
GET /.well-known/jwks.json
```

The endpoint returns a JSON Web Key Set containing the configured RSA public key.

| Field | Description |
|---|---|
| `kty` | Key type (`RSA`) |
| `use` | Key usage (`sig`) |
| `alg` | Signing algorithm (`RS256`) |
| `kid` | Key identifier |
| `n` | RSA modulus |
| `e` | RSA public exponent |

The RSA modulus and public exponent are represented as Base64URL-encoded unsigned integers without padding.

Consumer services use the JWKS endpoint to obtain public key material without accessing private signing credentials.

### 5.3. Key Rotation

The current implementation exposes a single configured public key.

Key rotation requires coordinated replacement of the signing key, verification key, and key identifier.

Consumer services must account for public key caching and refresh behavior during rotation.

Overlapping publication of multiple signing keys is not currently supported.

After key replacement, previously issued access tokens signed with the former private key can no longer be validated using the new public key.

Consumer services may continue accepting those tokens while retaining the former public key in their local caches.

## 6. Refresh Token Security

Refresh tokens allow clients to obtain new access tokens without resubmitting user credentials.

Unlike access tokens, refresh tokens are opaque, randomly generated credentials whose lifecycle is maintained in PostgreSQL.

### 6.1. Token Generation and Storage

Refresh tokens are generated using `SecureRandom` with 32 random bytes, encoded using URL-safe Base64 without padding.

Only the SHA-256 hash of the refresh token is persisted.

| Property | Value |
|---|---|
| Randomness | 256 bits |
| Encoding | Base64URL without padding |
| Storage | SHA-256 hash (hexadecimal) |
| Lifetime | 7 days |
| Persistence | PostgreSQL |
| Usage policy | Single-use rotation |

Each refresh token is associated with a user and tenant.

### 6.2. Token Rotation

A successful refresh operation marks the submitted refresh token as used and revoked, creates a replacement refresh token, and issues a new access token.

```mermaid
flowchart LR
    A[Valid Refresh Token] --> B[Token Rotation]
    B --> C[Previous Token Revoked]
    B --> D[New Refresh Token]
    D --> E[New Access Token]
```

The replacement refresh token receives a new seven-day lifetime.

Clients must replace their stored token pair after every successful refresh operation.

### 6.3. Reuse Detection

Previously used or revoked refresh tokens cannot be used again.

When reuse is detected, Auth Service revokes all remaining non-revoked refresh tokens associated with the corresponding user.

Refresh token validation checks token existence and tenant consistency before evaluating reuse and expiration.

Reuse detection takes precedence over expiration validation.

Tokens with inconsistent tenant associations or expired lifetimes are marked as used and revoked when rejected during rotation.

```mermaid
flowchart TD
    A[Refresh Request] --> B{Token State}
    B -->|Valid| C[Rotate Token]
    B -->|Used or Revoked| D[Revoke User Refresh Tokens]
    B -->|Expired or Tenant Mismatch| E[Revoke Submitted Token]
    B -->|Not Found| F[Reject Request]
    D --> F
    E --> F
```

This policy limits continued refresh token usage after a potential credential compromise.

Previously issued access tokens are not automatically blacklisted by refresh token reuse detection.

### 6.4. Transactional Consistency

Refresh token rotation is performed within a database transaction.

A pessimistic write lock is acquired when retrieving the submitted refresh token, serializing concurrent rotation attempts for the same token.

Revocation of the previous refresh token and persistence of its replacement are performed within the same transaction.

The transaction preserves security-related revocation changes when a `RefreshTokenValidationException` is raised.

The new access token is generated after the refresh token rotation transaction completes.

Clients should coordinate concurrent refresh requests to avoid triggering reuse detection through repeated submission of the same token.
## 7. Token Revocation

### 7.1. Logout

Logout revokes the submitted refresh token and blacklists the access token used to authenticate the request.

The refresh token must belong to the authenticated user and tenant and must not be expired, used, or revoked.

Refresh token revocation is persisted in PostgreSQL, while access token revocation is maintained in Redis.

The refresh token is marked revoked in a PostgreSQL transaction before the access
token is written to the Redis blacklist. The PostgreSQL transaction commits only
after the blacklist write succeeds. If Redis rejects the write, logout returns
`503 Service Unavailable`, the PostgreSQL revocation rolls back, and the client
can retry with the same tokens after Redis recovers. The AuthService fails closed
when it cannot read the blacklist. A successful Redis write followed by a failed
PostgreSQL commit can still leave an access token blacklisted while its refresh
token remains usable; the two stores have no shared atomic transaction. The
client must treat a non-204 response as an incomplete logout and retry or discard
its local tokens.

### 7.2. Access Token Blacklist

New access token blacklist entries use SHA-256 hashes rather than their original JWT values.

Blacklist keys follow this format:

```text
token-blacklist:<sha256_hash>
```

The SHA-256 hash is represented as a hexadecimal string.

Each entry has a TTL corresponding to the remaining lifetime of the revoked access token, expressed in milliseconds.

Blacklist entries are created only when the remaining token lifetime is positive.

Expired blacklist entries are automatically removed by Redis.

### 7.3. Blacklist Validation

During bearer authentication, Auth Service checks the blacklist after validating the JWT signature and claims.

Blacklisted access tokens are rejected with `401 Unauthorized` and the `invalid-token` problem code.

Redis-dependent blacklist validation follows a fail-closed policy.

Redis resource failures, timeouts, and Redis ACL errors during blacklist validation prevent authentication.

These failures produce a `503 Service Unavailable` response with the `authentication-service-unavailable` problem code.

Authentication does not proceed when blacklist validation fails due to these conditions.

### 7.4. Blacklist Key Compatibility

Only SHA-256-based keys are read or written. Legacy raw-token keys are not consulted.
Discarding Redis data does not cryptographically invalidate unexpired JWTs. Lost revocation
entries can allow previously revoked tokens to be accepted again. Discarding the local
test Redis requires clients to discard their old access tokens; production upgrades
must preserve revocation state or coordinate token invalidation.

Redis ACL disables anonymous access and separates `auth_app` from `redis_admin`.
The application receives only `auth_app` credentials. Runtime permissions are
limited to `SET`/`EXISTS` on `token-blacklist:*`, `INCR`/`EXPIRE` and
`EVAL`/`EVALSHA` on `rate-limit:*`, plus `PING` and `INFO` for connection and
health checks. `INFO` exposes server metadata and cannot be narrowed to a
section by this ACL. Selectors restrict commands and key patterns, but cannot
restrict `EVAL` to the application's exact script content. The disabled `default`
identity retains only `MULTI`, `EXEC`, `INCR`, and `PEXPIREAT` on rate-limit keys
to recover script effects from AOF; it remains unavailable for authentication.
The ACL file is generated before Redis starts, with SHA-256 password hashes and
mode 600, outside the data volume. Redis uses AOF with `appendfsync everysec`,
RDB snapshots, and `noeviction`. A normal restart test does not guarantee zero
loss after a crash: recent writes, including revocations, may be lost. Storage
usage and AOF rewrites require operational monitoring. Redis traffic has no TLS
in this local deployment.
Compose injects both Redis passwords as container environment variables, so
operators with access to Docker configuration metadata can read them. Restrict
Docker host access and use a dedicated secret delivery mechanism in production.

### 7.5. Distributed Revocation

Access token blacklist enforcement applies to authentication performed by Auth Service.

Consumer services performing independent JWT validation do not automatically consult the blacklist.

Consequently, revoked access tokens may remain valid in consumer services until their expiration, provided that all other token validation requirements are satisfied.

Immediate distributed revocation requires an additional mechanism shared between Auth Service and its consumers.

## 8. Authorization

Auth Service implements Role-Based Access Control (RBAC) using roles and permissions.

Roles group authorization capabilities, while permissions represent specific operations.

Roles and permissions are defined in a global authorization catalog shared across tenants. Role assignments are associated with tenant-scoped users.

### 8.1. Roles

| Role | Scope | Description |
|---|---|---|
| `USER` | Tenant | Standard authenticated access |
| `ADMIN` | Tenant | Tenant membership administration |
| `PLATFORM_ADMIN` | Platform | Platform-level administration |

`PLATFORM_ADMIN` is established through dedicated platform authentication and is independent of the persisted tenant role catalog.

### 8.2. Permissions

| Permission | Description | Assigned Role |
|---|---|---|
| `MEMBERSHIP_REQUEST_READ` | List tenant membership requests | `ADMIN` |
| `MEMBERSHIP_REQUEST_APPROVE` | Approve tenant membership requests | `ADMIN` |

The `USER` role has no explicit permissions in the current authorization catalog.

The persisted role and permission catalog is maintained through Flyway migrations.

### 8.3. Authorization Enforcement

Spring Security enforces authorization through HTTP security rules and method-level security.

During authentication, role names are mapped to Spring Security authorities using the `ROLE_` prefix, while permission names are used directly.

| Operation | Required Authorities |
|---|---|
| List membership requests | `ROLE_ADMIN` and `MEMBERSHIP_REQUEST_READ` |
| Approve membership requests | `ROLE_ADMIN` and `MEMBERSHIP_REQUEST_APPROVE` |

Tenant membership administration requires both the appropriate role and the corresponding permission.

Authorization decisions must also respect the authenticated tenant boundary. Tenant roles do not grant platform-level privileges.

### 8.4. Authority Resolution

Auth Service retrieves current user authorities from PostgreSQL during JWT-based authentication rather than relying on the authorization claims contained in the access token.

Consumer services performing independent JWT validation may use the roles and permissions included in the issued token to enforce their own authorization policies.

Consequently, changes to persisted authorities are not immediately reflected in previously issued access tokens when validated independently by consumers.

Consumer services are responsible for mapping token claims to their own authorization mechanisms and enforcing tenant-specific access restrictions.

## 9. Multi-Tenant Security

Auth Service uses a shared database and schema with application-level tenant isolation.

Tenant isolation is enforced through tenant-aware authentication, identity resolution, and data access operations.

### 9.1. Tenant Identification

Tenant identity is established through:

- Resolution of `tenantSlug` during login.
- Validated `tenantId` claims during bearer authentication.
- Persisted tenant associations during refresh token operations.

Tenant identifiers supplied through unverified request data must not be treated as authenticated tenant identities.

### 9.2. Tenant Context

`TenantContext` maintains the current tenant identifier using a `ThreadLocal<UUID>` during tenant-aware authentication and request processing.

During login, the context is established after resolving the tenant and before authenticating user credentials.

For bearer-authenticated requests, the context is established after token validation and blacklist verification.

Operations requiring an established tenant context use `TenantContext.require()`, which rejects access when no tenant identifier is available.

The context is cleared in `finally` blocks, including error scenarios, to prevent tenant information from leaking between requests.

### 9.3. Identity Isolation

User identities are scoped to individual tenants.

Email uniqueness is enforced within each tenant rather than globally. The same email address may identify different users in different tenants.

User identity lookups are scoped by email and tenant identifier.

Bearer authentication verifies that the persisted user belongs to the tenant and matches the user identifier contained in the validated access token.

### 9.4. Membership Administration

Membership requests are associated with a specific tenant.

During membership request submission, the target tenant is resolved using `tenantSlug`.

Tenant administrators can list and approve membership requests only within their authenticated tenant.

Membership administration operations obtain the tenant identifier from the authenticated tenant context rather than from client-supplied parameters.

Membership requests outside the authenticated tenant are treated as not found during approval.

Approval creates a new user with the `USER` role and removes the corresponding membership request within the same transaction.

### 9.5. Consumer Responsibilities

Consumer services must enforce tenant isolation and resource ownership using validated identity claims.

The `tenantId` claim establishes tenant scope, while `userId` identifies the authenticated user within that scope.

Tenant-scoped data access operations must use the validated tenant identifier rather than relying solely on client-supplied identifiers.

Resource ownership and access restrictions must be enforced according to each consumer service's authorization policies.

Roles and permissions do not replace tenant isolation or resource-level authorization.

## 10. Platform Administration

Platform administration uses a dedicated shared secret configured through `ADMIN_REGISTRATION_TOKEN`.

This authentication mechanism is independent of tenant JWT authentication.

The credential is supplied through the following HTTP header:

```http
X-Admin-Token: <platform_admin_token>
```

### 10.1. Credential Validation

The platform authentication filter compares the supplied credential with the configured credential using `MessageDigest.isEqual`.

Successful authentication establishes the `platform-admin` principal with the `ROLE_PLATFORM_ADMIN` authority.

Missing or invalid credentials are rejected with `401 Unauthorized` and the `invalid-platform-admin-token` problem code.

Authentication failures include the following challenge header when no existing `WWW-Authenticate` header is present:

```http
WWW-Authenticate: AdminToken
```

### 10.2. Protected Operations

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/admin/tenants` | Tenant provisioning |
| GET | `/actuator/prometheus` | Metrics collection |

Platform authentication and authorization use shared, context-path-aware endpoint matchers.

A tenant administrator cannot access platform operations using a tenant `ADMIN` access token.

### 10.3. Credential Protection

The platform administrator credential must be treated as a privileged secret.

The credential must be transmitted over secure HTTPS connections in production environments.

It must not be exposed through public repositories, client-side applications, application logs, or untrusted monitoring systems.

Access to the credential must be restricted to trusted administrative systems and authorized operators.

## 11. Rate Limiting

Auth Service implements distributed rate limiting using Redis.

Rate limits are applied according to the operation and resolved client address rather than individual user or tenant identities.

### 11.1. Rate Limit Policies

| Endpoint | Maximum Requests | Window |
|---|---:|---|
| `POST /auth/login` | 5 | 1 minute |
| `POST /auth/refresh` | 10 | 1 minute |
| `POST /admin/tenants` | 3 | 1 hour |
| `POST /auth/membership-requests` | 3 | 1 hour |

Rate limiting is enforced before authentication and controller-level request validation.

### 11.2. Distributed Counters

Rate limit counters use the following Redis key format:

```text
rate-limit:<operation>:<client_address>
```

Each counter represents a fixed time window beginning with the first request.

Counter increment and initial expiration are executed atomically through a Redis Lua script.

Subsequent requests increment the existing counter without extending its expiration.

Requests are allowed while the counter does not exceed the configured limit.

This allows multiple Auth Service instances sharing the same Redis infrastructure to enforce common rate limits.

### 11.3. Client Address Resolution

Rate limiting uses the client address returned by `HttpServletRequest.getRemoteAddr()`.

IPv4 and IPv6 addresses are normalized before being used as rate limit identifiers.

Addresses that cannot be normalized share the `invalid-client-address` fallback identifier within each operation.

Client address resolution behind reverse proxies depends on the trusted proxy configuration described in Section 12.

### 11.4. Rate Limit Enforcement

Requests exceeding the configured limit are rejected with:

```http
HTTP/1.1 429 Too Many Requests
Retry-After: <window_seconds>
```

The response uses the `rate-limit-exceeded` problem code.

The `Retry-After` header represents the configured window duration rather than the exact remaining counter lifetime.

Redis-dependent rate limiting follows a fail-closed policy.

Data access failures during rate limit evaluation result in `503 Service Unavailable` with the `rate-limit-service-unavailable` problem code, preventing requests from bypassing the configured limits.

Rate limit rejections and evaluation errors are recorded through Micrometer counters grouped by operation.
## 12. Trusted Proxy Configuration

Auth Service uses the connection peer address by default.

Forwarded-header processing must be explicitly enabled and configured when the application operates behind trusted reverse proxies.

### 12.1. Direct Connections

The default configuration disables forwarded-header interpretation:

```properties
FORWARD_HEADERS_STRATEGY=none
```

Client-supplied forwarding headers do not determine the rate limit identity in this configuration.

The connection peer address is used as the client address.

### 12.2. Reverse Proxy Deployments

Native Tomcat forwarded-header processing can be enabled through:

```properties
FORWARD_HEADERS_STRATEGY=native
```

Trusted proxy configuration uses the following environment variables:

| Variable | Default | Purpose |
|---|---|---|
| `TRUSTED_PROXY_INTERNAL_PROXIES` | `^$` | Regular expression identifying trusted internal proxies |
| `TRUSTED_PROXY_CHAIN` | Empty | Regular expression identifying additional trusted proxies |

The default proxy expressions do not authorize any proxy addresses.

Enabling native forwarded-header processing does not automatically establish trust in reverse proxies.

The configured expressions must match only explicitly trusted proxy addresses.

These values are regular expressions, not CIDR ranges.

### 12.3. Forwarded Headers

Native proxy handling uses:

| Header | Purpose |
|---|---|
| `X-Forwarded-For` | Client address resolution |
| `X-Forwarded-Proto` | Original request protocol |

Tomcat processes forwarding headers according to the configured proxy trust rules before the application applies rate limiting.

The rate limiting filter uses the resulting client address through `HttpServletRequest.getRemoteAddr()` rather than reading forwarding headers directly.

### 12.4. Deployment Requirements

Trusted proxy deployments must ensure that:

- Incoming forwarding headers are sanitized by the trusted edge proxy.
- Proxy trust expressions are restricted to authorized infrastructure.
- Direct backend access is restricted.
- Untrusted clients cannot bypass the controlled proxy path.
- Proxy trust configuration reflects the actual deployment topology.

Overly permissive proxy expressions can allow untrusted forwarding information to influence client address resolution and undermine client address-based security controls.

## 13. Security Error Handling

Auth Service uses RFC 9457 Problem Details for machine-readable HTTP error responses.

Security filters and Spring Security exception handlers use the same error representation as application-level exception handling.

The OpenAPI contract defines a shared `ProblemDetail` schema and reusable error responses to maintain consistency across documented API operations.

### 13.1. Error Response Format

```json
{
  "type": "/problems/invalid-token",
  "title": "Invalid token",
  "status": 401,
  "detail": "The access token is invalid.",
  "instance": "/auth/logout",
  "code": "invalid-token"
}
```

Error responses use the following media type:

```http
Content-Type: application/problem+json
```

The `code` extension provides a machine-readable error identifier using kebab-case.

Validation errors may include an additional `fieldErrors` property containing field names mapped to validation messages.

The `fieldErrors` property is omitted when no field-level errors are available.

### 13.2. Security Error Codes

| HTTP Status | Error Code | Description |
|---|---|---|
| 401 | `unauthorized` | Authentication required |
| 401 | `invalid-credentials` | Invalid authentication credentials |
| 401 | `invalid-token` | Invalid or revoked access token |
| 401 | `invalid-refresh-token` | Invalid refresh token |
| 401 | `invalid-platform-admin-token` | Missing or invalid platform credential |
| 403 | `access-denied` | Insufficient authorization |
| 429 | `rate-limit-exceeded` | Rate limit exceeded |
| 503 | `authentication-service-unavailable` | Redis resource access failure or timeout during blacklist validation |
| 503 | `rate-limit-service-unavailable` | Data access failure during rate limit evaluation |

Clients should use the HTTP status and machine-readable error code rather than relying on human-readable error messages.

Security error responses must avoid exposing passwords, token values, private keys, stack traces, or sensitive infrastructure information.

### 13.3. Authentication Challenges and Response Headers

Bearer authentication failures handled by the JWT authentication filter or authentication entry point include:

```http
WWW-Authenticate: Bearer
```

Platform authentication failures include:

```http
WWW-Authenticate: AdminToken
```

Authentication challenge headers are added when an existing `WWW-Authenticate` header is not present.

Rate limit violations include:

```http
Retry-After: <window_seconds>
```

The `Retry-After` value represents the configured rate limit window in seconds rather than the exact remaining counter lifetime.

Dependency failures resulting in `503 Service Unavailable` are distinguished from authentication failures resulting in `401 Unauthorized`.

### 13.4. Request Correlation

Auth Service supports request correlation through the `X-Request-Id` HTTP header.

Clients may provide a request identifier containing between 1 and 128 characters from the following character set:

```text
[A-Za-z0-9._-]
```

Missing or invalid request identifiers are replaced with a generated UUID.

The resolved identifier is returned in the response through the `X-Request-Id` header and associated with the logging context using the `requestId` MDC key.

The logging context is cleared after request processing, including error scenarios.

Request identifiers allow clients and operators to correlate HTTP responses, including security errors, with application logs.

## 14. Security Configuration

Security credentials and token configuration are externalized through environment variables.

### 14.1. Required Security Configuration

| Variable | Description |
|---|---|
| `JWT_PRIVATE_KEY` | Base64-encoded PKCS#8 RSA private key |
| `JWT_PUBLIC_KEY` | Base64-encoded X.509 SubjectPublicKeyInfo RSA public key |
| `JWT_ISSUER` | Expected token issuer |
| `JWT_AUDIENCE` | Expected token audience |
| `JWT_KEY_ID` | Signing key identifier |
| `JWT_EXPIRATION` | Access token lifetime in milliseconds |
| `ADMIN_REGISTRATION_TOKEN` | Platform administrator credential |

Required security configuration is validated during application startup.

RSA keys must contain at least 2048 bits and form a valid key pair.

The access token lifetime must be a positive integer expressed in milliseconds.

Missing or invalid required security configuration prevents successful application startup.

### 14.2. Secret Management

Private keys, platform credentials, and database passwords must be supplied through controlled deployment configuration.

Production secrets must not be committed to version control or exposed through application logs.

The `.env.example` file provides configuration placeholders and example values without containing operational credentials.

Development and production environments should use independent signing key pairs and platform credentials.

Public keys, issuer identifiers, audience identifiers, and key identifiers are not secrets, but their configuration must be protected against unauthorized modification.

### 14.3. Transport Security

Production deployments must protect external communication using HTTPS.

When TLS termination occurs at a reverse proxy, the connection between the proxy and Auth Service must be protected according to the deployment's network security requirements.

PostgreSQL and Redis should remain accessible only to authorized infrastructure and application components.

Reverse proxy deployments must follow the trusted proxy configuration requirements described in Section 12.

### 14.4. Client Credential Handling

Clients are responsible for protecting access and refresh tokens against unauthorized access.

Clients must:

- Use secure transport when submitting credentials or tokens.
- Store tokens using security mechanisms appropriate to the client environment.
- Avoid exposing tokens through URLs or logs.
- Replace both access and refresh tokens after successful rotation.
- Coordinate concurrent refresh operations.
- Remove locally stored tokens after logout.

## 15. Security Limitations

The current security model has the following limitations:

- **Key rotation:** JWKS exposes a single configured public key without overlapping key publication. Key rotation requires coordination with consumer services.
- **Distributed revocation:** Independent JWT validation does not automatically observe access token blacklist entries. Revoked access tokens may remain valid in consumer services until expiration.
- **Authority changes:** Previously issued access tokens may contain outdated roles and permissions when consumer services rely on token claims for authorization.
- **Refresh token reuse:** Reuse detection revokes remaining refresh tokens but does not automatically revoke previously issued access tokens.
- **Logout consistency:** PostgreSQL revocation rolls back if the Redis blacklist write fails, but the stores have no shared atomic transaction. A PostgreSQL commit failure after a successful Redis write may leave the access token blacklisted while the refresh token remains usable. Logout returns an error rather than confirming success; clients should retry or discard local tokens.
- **Authorization customization:** Roles and permissions are globally defined rather than customizable per tenant.
- **Tenant isolation:** Tenants share the same database and schema. Isolation depends on correct application-level enforcement of tenant boundaries.
- **Rate limiting:** Address-based limits may affect multiple users sharing the same network address and do not provide account-based throttling. Fixed-window counters may also allow request bursts across consecutive window boundaries.
- **Identity enumeration:** Public membership request responses may distinguish existing users from pending membership requests.
- **Platform credentials:** Platform administration relies on a shared configured credential rather than individually authenticated platform administrator identities, preventing individual credential revocation and operator identification through this mechanism.
- **Infrastructure availability:** Redis-dependent security controls follow a fail-closed policy for handled dependency failures, reducing service availability when required Redis operations cannot be completed.
- **Database migration credentials:** Flyway uses a separate non-administrative owner role, but its credential is available to the application process during startup. Compromise of that process can expose migration privileges as well as runtime privileges.
- **Protocol support:** Authentication uses a custom JWT-based model without OAuth2 Authorization Server or OpenID Connect provider support.

## 16. Related Documentation

- [Project Overview](../README.md)
- [Architecture](architecture.md)
- [API Reference](api.md)
- [Deployment](deployment.md)
- [Testing](testing.md)
