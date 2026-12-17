# Architecture

## 1. Architectural Overview

Auth Service is an independent authentication and authorization microservice built with Java 21 and Spring Boot. It is designed to provide reusable identity and access management capabilities for applications and distributed systems across different business domains, with native support for multi-tenancy.

Its responsibilities include tenant provisioning, tenant-aware authentication, JWT issuance and validation, refresh token rotation and reuse detection, role-based and permission-based authorization, tenant membership approval, access token revocation, rate limiting, and public key distribution through JWKS.

The application follows a conventional layered architecture. Controllers expose HTTP contracts, services coordinate application workflows, repositories manage persistent data, and servlet filters establish request security context. HTTP authentication is stateless; identity records and temporary security state are maintained in PostgreSQL and Redis respectively.

Auth Service does not own business-domain resources. Consumers remain responsible for authorization and isolation of their own resources. The service provides a custom JWT-based authentication contract, not an OAuth2 or OpenID Connect authorization server.

## 2. Technology Stack

| Concern | Technology |
|---|---|
| Runtime | Java 21, Spring Boot 4.0.9 |
| HTTP | Spring MVC, embedded Tomcat |
| Security | Spring Security, BCrypt |
| Tokens | JJWT 0.11.5, RS256, JWKS |
| Persistence | PostgreSQL, Spring Data JPA |
| Schema evolution | Flyway |
| Temporary security state | Redis |
| API documentation | Springdoc OpenAPI 3.0.3 |
| Observability | Actuator, Micrometer, Prometheus, OpenTelemetry |
| Build | Maven |
| Testing | JUnit 5, Mockito, Spring Security Test, Testcontainers |
| Local deployment | Docker Compose |

## 3. Package Organization

The application is organized under `com.auth.authservice` according to technical responsibilities.

| Area | Responsibility |
|---|---|
| Controllers | HTTP endpoints, input validation and response mapping |
| Services | Authentication, token lifecycle, membership and security workflows |
| Security | Request filters, tenant context and authentication infrastructure |
| Entities and repositories | JPA persistence model and database access |
| Configuration | Spring Security, application properties and infrastructure configuration |
| Exception handling | Consistent RFC 9457 error responses |

The application follows a layered architecture with a clear separation of responsibilities. Controllers delegate application operations to services, while services interact with repositories to manage persistent data. Security filters intercept incoming requests and rely on dedicated security services to enforce authentication, token validation, and rate limiting before protected controller execution.

## 4. Core Components

| Component | Responsibility |
|---|---|
| `AuthService` | Coordinates authentication and token lifecycle workflows |
| `JwtService` | Issues RS256 access tokens, validates tokens and provides public JWK material |
| `RefreshTokenService` | Manages persisted refresh tokens and their lifecycle |
| `TokenBlacklistService` | Stores and checks access token revocation entries in Redis |
| `RateLimitService` | Maintains Redis-backed request counters |
| `RateLimitFilter` | Applies endpoint-specific rate limits |
| `JwtAuthenticationFilter` | Validates bearer tokens and establishes authenticated identity |
| `CustomUserDetailsService` | Loads tenant-scoped persisted users and authorities |
| `PlatformAdminAuthenticationFilter` | Authenticates platform administration requests separately from tenant JWTs |
| `TenantContext` | Holds the current tenant identifier during request processing |
| `SecurityConfig` | Configures the stateless security chain and endpoint authorization |
| `MembershipRequestService` | Coordinates tenant membership workflows |
| `GlobalExceptionHandler` | Maps MVC exceptions to HTTP problem responses |
| `ProblemDetailFactory` | Creates consistent RFC 9457 problem details |
| `ProblemDetailResponseWriter` | Serializes problem responses originating outside MVC |

## 5. System Architecture
```mermaid
flowchart TD
    C[Client]

    subgraph AS[AuthService]
        F[Security Filters]
        CT[REST Controllers]
        S[Application Services]
        J[JWT Service]
        R[Repositories]

        F --> CT
        CT --> S
        S --> J
        S --> R
    end

    C --> F
    R --> P[(PostgreSQL)]
    F --> RD[(Redis)]
    S --> RD

    MS[Consumer Microservice]
    MS -.->|JWKS| F
    C -->|Bearer JWT| MS
```

The diagram illustrates the high-level architecture of Auth Service, its internal components, external dependencies, and integration with consumer microservices. The relationships represent logical dependencies rather than direct Java method calls.

Incoming requests pass through security filters before reaching REST controllers. Application services coordinate identity and access management workflows, use the JWT Service for token operations, and access persistent data through repositories.

PostgreSQL stores identity and authorization data, while Redis maintains temporary security state for token revocation and rate limiting through dedicated security services. Flyway manages database schema evolution and the authorization catalog.

Consumer microservices retrieve public keys through JWKS and independently validate JWT access tokens without contacting Auth Service for every protected request. Each consumer remains responsible for authorization and resource isolation within its own domain.

## 6. Data Model and Relationships

```mermaid
erDiagram
    direction LR
    TENANT ||--o{ USER : contains
    TENANT ||--o{ MEMBERSHIP_REQUEST : receives
    USER ||--o{ REFRESH_TOKEN : owns
    USER }o--o{ ROLE : has
    ROLE }o--o{ PERMISSION : grants

    style TENANT fill:#DBEAFE,stroke:#2563EB,color:#1E3A8A
    style USER fill:#DBEAFE,stroke:#2563EB,color:#1E3A8A
    style MEMBERSHIP_REQUEST fill:#DBEAFE,stroke:#2563EB,color:#1E3A8A
    style ROLE fill:#EDE9FE,stroke:#7C3AED,color:#4C1D95
    style PERMISSION fill:#EDE9FE,stroke:#7C3AED,color:#4C1D95
    style REFRESH_TOKEN fill:#DCFCE7,stroke:#16A34A,color:#14532D
```


The diagram represents the conceptual data model and its primary entity relationships rather than the complete physical database schema.

| Entity | Responsibility |
|---|---|
| Tenant | UUID identity boundary with an administrator-defined stable unique slug and a non-unique descriptive name |
| User | Tenant-scoped identity and password hash |
| Role | Global authorization role |
| Permission | Named authorization capability |
| RefreshToken | Persistent refresh-token lifecycle state |
| MembershipRequest | Request to join an existing tenant |


User email uniqueness is enforced within each tenant. Roles and permissions form a global authorization catalog, while role assignments remain scoped to individual users within their respective tenants. The `user_roles` and `role_permissions` associations establish the authorization relationships within the RBAC model.

Refresh tokens are stored as SHA-256 hashes rather than plaintext.

Upon membership approval, a new user is created with the `USER` role, and the original membership request is deleted within the same transaction.

## 7. Multi-Tenancy Architecture

Auth Service implements multi-tenancy through a shared database and schema, with logical data isolation enforced at the application level.

```mermaid
flowchart TD
    subgraph A[Tenant Alpha]
        A1[Admin]
        A2[User]
    end

    subgraph B[Tenant Beta]
        B1[Admin]
        B2[User]
    end


   A -->|tenantSlug: alpha| AS[AuthService]
    B -->|tenantSlug: beta| AS

    AS --> TC[Tenant Context]
    TC --> R[Tenant-scoped Data Access]
    R --> DB[(Shared PostgreSQL)]
```


Login uses tenantSlug, email, and password to authenticate a user within a specific tenant. Issued JWT access tokens include `tenantId` and `userId` claims, establishing the authenticated identity and tenant scope.

For bearer-authenticated requests, the security filter validates the token, establishes `TenantContext`, and verifies the persisted user identity within the corresponding tenant. The context is cleared after request processing, including error scenarios.

Tenant administrators manage membership requests exclusively within their own tenant, while platform administration operates under a separate security mechanism.

Consumer microservices are responsible for enforcing tenant isolation and resource ownership within their own domains.

## 8. Authorization Model

Auth Service implements Role-Based Access Control (RBAC) through a global catalog of roles and permissions, with authorization scoped to individual tenants. Platform administration operates through a separate security mechanism.

| Authority | Scope | Permissions or Capabilities |
|---|---|---|
| `USER` | Tenant | Standard authenticated access |
| `ADMIN` | Tenant | `MEMBERSHIP_REQUEST_READ`, `MEMBERSHIP_REQUEST_APPROVE` |
| `PLATFORM_ADMIN` | Platform | Tenant provisioning and protected operational access |

Tenant administrators must possess the required role and permission to manage membership requests within their own tenant.

Platform administration is authenticated through `X-Admin-Token`, independently of tenant JWT authentication, using the `ROLE_PLATFORM_ADMIN` authority.

JWT authorization claims reflect the user's roles and permissions at issuance time. Auth Service retrieves current authorities from persistent storage during bearer authentication, while consumer microservices rely on the authorization claims contained in the issued token.

## 9. Authentication Flows

The following diagrams describe successful paths at a logical level. Error responses and endpoint contracts belong in the [API documentation](api.md), and security controls are detailed in [Security](security.md).

### 9.1. Login

```mermaid
sequenceDiagram
    participant C as Client
    participant A as Auth Service
    participant R as Redis
    participant P as PostgreSQL

    C->>A: POST /auth/login
    Note over C,A: tenantSlug, email, password
    A->>R: Check rate limit
    R-->>A: Allowed
    A->>P: Resolve tenant and load user
    P-->>A: User credentials and authorities
    A->>A: Validate credentials
    A->>A: Generate access and refresh tokens
    A->>P: Store hashed refresh token
    A-->>C: Access and refresh tokens
```
Login follows the same tenant-aware and rate-limited authentication flow for tenant administrators and regular members. The service validates credentials using BCrypt and issues an RS256-signed access token containing identity and authorization claims, along with a refresh token stored as a SHA-256 hash.

`TenantContext` is established during authentication and cleared after processing.

### 9.2. Refresh Token Rotation

```mermaid
sequenceDiagram
    participant C as Client
    participant A as Auth Service
    participant R as Redis
    participant P as PostgreSQL

    C->>A: POST /auth/refresh
    A->>R: Check rate limit
    R-->>A: Allowed
    A->>P: Retrieve refresh token

    alt Valid token
        A->>P: Rotate refresh token
        A-->>C: New token pair
    else Invalid token or reuse
        A->>P: Apply revocation policy
        A-->>C: Authentication error
    end
```
Refresh requests are rate-limited. Each successful refresh operation issues a new token pair and revokes the previous refresh token. Token rotation is performed within a database transaction.

If refresh token reuse is detected, all remaining refresh tokens associated with the user are revoked. Clients must replace their stored refresh token after each successful refresh.

### 9.3. Logout

```mermaid
sequenceDiagram
    participant C as Client
    participant A as Auth Service
    participant R as Redis
    participant P as PostgreSQL

    C->>A: POST /auth/logout
    Note over C,A: Bearer JWT and refresh token
    A->>P: Revoke refresh token
    A->>R: Blacklist access token with TTL
    A-->>C: 204 No Content
```
Logout requires a valid access token and its associated refresh token. The service revokes the refresh token in PostgreSQL and stores a SHA-256 hash of the access token in the Redis blacklist, with a TTL corresponding to its remaining lifetime.

Access token revocation is enforced by Auth Service. Consumer microservices performing local JWT validation do not automatically observe the blacklist state.


### 9.4. Protected Request Authentication

```mermaid
sequenceDiagram
    participant C as Client
    participant A as Auth Service
    participant R as Redis
    participant P as PostgreSQL

    C->>A: Protected request with Bearer JWT
    A->>A: Validate access token
    A->>R: Check token revocation
    R-->>A: Token not revoked
    A->>P: Load tenant-scoped user
    P-->>A: User identity and authorities
    A->>A: Authenticate and authorize request
    A->>A: Execute protected operation
    A-->>C: HTTP response
```

Protected requests require a valid, non-revoked JWT access token. The security filter validates the token, checks its revocation status in Redis, and establishes `TenantContext` before retrieving the persisted user identity and current authorities.

Spring Security enforces authentication and authorization before protected operations execute. Invalid or revoked tokens are rejected, and Redis connection failures during revocation checks prevent authentication.

`TenantContext` is cleared after request processing, including error scenarios.

### 9.5. Platform Administration

```mermaid
sequenceDiagram
    participant C as Platform Operator
    participant A as Auth Service
    participant E as Administrative Endpoint

    C->>A: Request with X-Admin-Token
    A->>A: Validate platform credential

    alt Valid credential
        A->>A: Establish ROLE_PLATFORM_ADMIN
        A->>E: Authorize operation
        E-->>C: HTTP response
    else Missing or invalid credential
        A-->>C: 401 Unauthorized
    end
```
Platform administration uses a dedicated credential provided through the `X-Admin-Token` header. Successful authentication establishes the `ROLE_PLATFORM_ADMIN` authority, granting access to designated platform operations.

This mechanism operates independently of tenant JWT authentication. The tenant `ADMIN` role does not grant platform-level privileges.

## 10. Service Integration
Auth Service integrates with consumer services through REST APIs and JWT-based authentication, without requiring access to its internal implementation or database.

```mermaid
sequenceDiagram
    participant C as Client
    participant A as Auth Service
    participant S as Consumer Service

    C->>A: POST /auth/login
    A-->>C: Access and refresh tokens
    C->>S: Request with Bearer JWT

    opt Public key retrieval or refresh
        S->>A: GET /.well-known/jwks.json
        A-->>S: Public RSA key set
    end

    S->>S: Validate JWT
    S->>S: Authorize resource access
    S-->>C: HTTP response
```

Consumer services retrieve trusted public keys through JWKS and independently validate JWT access tokens, including the RS256 signature, issuer, audience, expiration, and required identity claims. Key selection uses `kid`, while `tenantId` and `userId` must be valid UUIDs.

Consumers use identity and authorization claims to enforce their own access policies, tenant isolation, and resource ownership.

Local JWT validation eliminates the need for synchronous authentication requests to Auth Service for every protected operation. However, public key retrieval depends on JWKS availability, and changes to token revocation or persisted authorities are not automatically reflected in previously issued tokens.

## 11. Architectural Decisions and Trade-offs

The following table summarizes the key architectural decisions, their benefits, and associated trade-offs.

| Decision | Benefit | Trade-off |
|---|---|---|
| Layered architecture | Clear separation of responsibilities and maintainability | Coupling to the Spring ecosystem |
| Shared database and schema | Simplified infrastructure and tenant management | Requires consistent tenant isolation at the application level |
| RS256 and JWKS | Independent token verification without sharing private keys | Requires key distribution, caching, and rotation management |
| Local JWT validation | Reduced runtime coupling between services | Revocation and authority changes are not immediately visible |
| PostgreSQL and Redis | Separation of persistent data and temporary security state | Additional infrastructure and availability dependencies |
| Global RBAC catalog | Consistent role and permission definitions | Limited tenant-specific authorization customization |
| Flyway-managed authorization catalog | Reproducible and version-controlled authorization data | Catalog changes require database migrations |
| Refresh token rotation | Limits token reuse and enables reuse detection | Requires persistent token state and lifecycle management |
| Fail-closed Redis security checks | Prevents security control bypass during dependency failures | Reduced availability during Redis failures |
| Trusted proxy handling | Centralized client address resolution | Requires explicit proxy trust configuration |
| RFC 9457 error responses | Consistent and machine-readable API errors | Requires consistent error handling across application and security layers |

## 12. Known Limitations

- **Key rotation:** The JWKS endpoint exposes a single configured public key, without support for overlapping keys during rotation.
- **Distributed token revocation:** Consumers performing local JWT validation do not automatically observe access token revocation or changes to persisted user authorities.
- **Tenant isolation:** Consumer services are responsible for enforcing tenant isolation and resource ownership within their respective domains.
- **Authorization customization:** Roles and permissions are defined globally, without support for tenant-specific authorization catalogs.
- **Infrastructure availability:** Security operations that depend on Redis may become unavailable during connectivity failures.
- **Protocol support:** Auth Service provides custom JWT-based authentication without implementing OAuth2 Authorization Server or OpenID Connect provider protocols.
## 13. Related Documentation

- [Project overview](../README.md)
- [Security](security.md)
- [API and service integration](api.md)
- [Deployment](deployment.md)
- [Testing](testing.md)
