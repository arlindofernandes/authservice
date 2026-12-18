# 🔐 Auth Service

Authentication and Authorization Service built with **Spring Boot**, designed for secure and scalable SaaS applications.

Implements JWT authentication, Role-Based Access Control (RBAC), refresh token rotation with reuse detection, and multi-tenant architecture.

---

## ⭐ Highlights

- Multi-tenant architecture (SaaS-ready)
- Tenant-based authentication using a unique tenant slug
- Refresh token rotation with reuse detection
- Redis-based access token blacklist
- Redis-backed rate limiting for public authentication endpoints
- Tenant-scoped authentication and membership approval
- RFC 9457 Problem Details error responses
- Platform-administrator protection for tenant creation and metrics
- Interactive OpenAPI documentation with Swagger UI

---

## 🚀 Tech Stack

- Java 21
- Spring Boot
- Spring Security
- JWT (JJWT)
- PostgreSQL
- Redis
- Flyway (database migrations)
- Docker & Docker Compose
- Spring Boot Actuator
- JUnit 5
- Testcontainers

---

## 📌 Features

- ✅ Administrative tenant registration
- ✅ JWT authentication
- ✅ Refresh token rotation and reuse detection
- ✅ Role-Based Access Control (RBAC)
- ✅ Permission management
- ✅ Logout with token revocation and Redis blacklist
- ✅ Protected endpoints
- ✅ Database versioning with Flyway
- ✅ Multi-tenant architecture
- ✅ Tenant-scoped email uniqueness
- ✅ Support for different email domains within the same tenant
- ✅ Tenant identification using a unique slug
- ✅ Membership requests approved by a tenant administrator
- ✅ Redis-backed rate limiting for authentication endpoints
- ✅ RFC 9457 error contract (`application/problem+json`)
- ✅ Platform administrator authentication with `X-Admin-Token`
- ✅ OpenAPI documentation with Swagger UI
- ✅ Integration tests with PostgreSQL and Redis using Testcontainers

---

## 🏗️ Architecture

The project follows a layered architecture, separating HTTP handling, business logic, data access, and security responsibilities.

### System Architecture

```mermaid
flowchart TD
    Client["Client / Frontend"]

    subgraph AuthService["Auth Service - Spring Boot"]
        Security["Spring Security"]
        Filter["JWT Authentication Filter"]
        Controller["Controllers"]
        Service["Services"]
        Repository["Repositories"]
        TenantContext["TenantContext"]

        Client --> Security
        Security --> Filter
        Filter --> TenantContext
        Filter --> Controller
        Controller --> Service
        Service --> Repository
    end

    Repository --> PostgreSQL[("PostgreSQL")]
    Service --> Redis[("Redis")]

    PostgreSQL --- Data["Users / Tenants / Roles / Permissions / Refresh Tokens"]
    Redis --- Blacklist["Access Token Blacklist"]
```

### Application Layers

- **Controller** → handles HTTP requests
- **Service** → implements business logic
- **Repository** → manages data access
- **Security** → JWT, filters, and authentication logic
- **DTO** → request and response models
- **Config** → application configuration
- **Entity** → JPA domain entities

---

## 🧩 Multi-Tenant Design

This project implements a shared database and shared schema architecture.

```text
Shared Database + Shared Schema + tenant_id
```

### Key Concepts

- Each user belongs to a **tenant**.
- Each tenant has an internal UUID and a stable, administrator-defined unique **slug** used during authentication.
- Tenant names are descriptive and may be shared by different tenants.
- Users are identified by their email within their tenant.
- The same email address can exist in different tenants.
- Users within the same tenant can have different email domains.
- `tenant_id` is included in the JWT claims.
- `TenantContext` (ThreadLocal) propagates the current tenant context during request processing.
- Tenant isolation is enforced through tenant-aware authentication and data access.

### Example

```text
Tenant: Acme
Slug: acme

admin@acme.com  → Tenant: Acme (ADMIN)
user@gmail.com  → Tenant: Acme (USER)
```

Both users belong to the same tenant, even though their email domains are different.

---

## 🔐 Authentication Flow

The authentication process supports platform-controlled tenant creation and tenant-based login.

### Registration, Membership and Login

```mermaid
flowchart TD
    A["Platform administrator"] --> B["Create tenant with admin credentials"]
    B --> C["Create Tenant"]
    C --> D
    D["Assign ADMIN role"] --> E["Create User"]
    E --> F["Generate Access and Refresh Tokens"]

    O["Membership Request"] --> P["Provide tenantSlug, email and password"]
    P --> Q["Store pending request"]
    Q --> R["Tenant ADMIN approves request"]
    R --> S["Create USER"]

    I["User Login"] --> J["Provide tenantSlug, email and password"]
    J --> K["Find Tenant by Slug"]
    K --> L["Validate User Credentials"]
    L --> M["Generate JWT with tenantId and userId"]
    M --> N["Authenticated Requests"]
```

### Authentication Rules

1. A platform administrator creates a new tenant and its initial **ADMIN** user.
2. Tenant creation requires the `X-Admin-Token` platform secret.
3. To join an existing tenant, a person submits a membership request with its slug.
4. An **ADMIN** of that tenant approves the request, creating the **USER** account.
5. The tenant is identified during login using its unique slug.
6. JWT tokens include the user's `tenantId`.
7. JWT access tokens include `tenantId` and `userId`; authenticated requests use them to establish the tenant context and validate the persisted user identity.
8. Tenant creation is available only through `POST /admin/tenants`; the legacy `POST /auth/register` route is not available.

---

## 🔄 Token Flow

The service uses short-lived access tokens and refresh tokens to maintain authenticated sessions.

### Token Lifecycle

```mermaid
flowchart TD
    A["Login"] --> B["Access Token + Refresh Token"]

    B --> C["Access Token"]
    C --> D["Authenticated API Requests"]

    B --> E["Refresh Token"]
    E --> F["Refresh Request"]

    F --> G{"Refresh Token Valid?"}

    G -->|No| H["Reject Request"]
    G -->|Yes| I["Revoke Current Refresh Token"]

    I --> J["Generate New Token Pair"]
    J --> K["Return New Access and Refresh Tokens"]

    I --> L["Previous Refresh Token Invalidated"]
```

Refresh token reuse detection prevents previously rotated tokens from being reused.

---

## 🔒 Security

- Passwords hashed with BCrypt.
- Access tokens signed with RSA (`RS256`), with issuer, audience, expiration, `jti`, `tenantId`, and `userId` validation.
- Token expiration and required claims enforced before Redis or database access.
- Refresh token rotation with reuse detection.
- Refresh tokens stored as SHA-256 hashes.
- Role- and permission-based authorization.
- Access token blacklist using Redis.
- Rate limiting by client address: login (5/min), refresh (10/min), tenant creation and membership requests (3/hour).
- Stateless HTTP security configuration.
- Tenant-aware authentication and isolation.
- Tenant creation and Prometheus metrics require the platform-administrator credential and `ROLE_PLATFORM_ADMIN`.
- Platform endpoint matching is context-path aware.

### Error Responses

Errors use [RFC 9457 Problem Details](https://www.rfc-editor.org/rfc/rfc9457) with
`Content-Type: application/problem+json`. Every problem includes `type`, `title`,
`status`, `detail`, `instance`, and a stable application `code`.

```json
{
  "type": "/problems/invalid-token",
  "title": "Invalid token",
  "status": 401,
  "detail": "The access token is invalid.",
  "instance": "/tenants/membership-requests",
  "code": "invalid-token"
}
```

Relevant security codes include `unauthorized`, `access-denied`, `invalid-token`,
`rate-limit-exceeded`, `rate-limit-service-unavailable`, and
`invalid-platform-admin-token`. Clients should use the HTTP status and `code`,
not the human-readable `detail`, for programmatic handling.

---

## ⚙️ Running the Project

### Requirements

- Java 21
- Docker
- Docker Compose

### Run with Docker

Create the local environment file and generate an RSA key pair for JWT signing:

```bash
cp .env.example .env
chmod 600 .env
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out jwt-private.pem
openssl pkcs8 -topk8 -nocrypt -in jwt-private.pem -outform DER | base64 -w0
openssl pkey -in jwt-private.pem -pubout -outform DER | base64 -w0
```

Set the private-key and public-key output in `JWT_PRIVATE_KEY` and
`JWT_PUBLIC_KEY` in `.env`. Also set a production `JWT_ISSUER`,
`JWT_AUDIENCE`, and unique `JWT_KEY_ID`. Set three distinct strong database
passwords before starting the stack:

```bash
docker compose up --build -d
docker compose logs -f auth-service
```

Compose is intended for development. Its image runs with a JRE as a non-root
user and uses development resource limits. For deployment, publish the image
with an immutable version tag (for example, `registry.example/auth-service:1.2.0`)
and set `AUTH_SERVICE_IMAGE` to that tag in Kubernetes, ECS, or your VM runtime.

The GitHub Actions pipeline runs `clean verify`, CodeQL analysis, and a Trivy
image scan on every push and pull request. Pushing a tag such as `v1.2.0`
publishes immutable image tags to GitHub Container Registry (`ghcr.io`).

The API is available at:

```text
http://localhost:8080
```

Interactive API documentation is available at:

```text
http://localhost:8080/swagger-ui/index.html
```

The OpenAPI specification is exposed at `/v3/api-docs`.

Tokens are signed with RS256. Other microservices can validate them using the
public JSON Web Key Set at `/.well-known/jwks.json`; they must validate the
configured issuer and audience in addition to the signature.

Operational probes are available without authentication:

```text
http://localhost:8080/actuator/health/liveness
http://localhost:8080/actuator/health/readiness
```

The readiness probe checks PostgreSQL and Redis; the liveness probe only checks
the application process, preventing unnecessary restarts during a shared
dependency outage.

Every response includes `X-Request-Id`. A caller may send a valid value for
that header (for example, one generated by an API gateway); otherwise the
service generates one and includes it in its logs and response.

Application logs are emitted as JSON and include the request correlation data.
Prometheus metrics are available at `/actuator/prometheus` with the
`X-Admin-Token` header; do not expose that endpoint publicly. In addition to
JVM and HTTP metrics, it exposes successful and failed logins, refresh-token
reuse, rejected rate-limit requests, and the current number of pending
membership requests.

The database pool and network timeouts are configured through `DB_POOL_*`,
`DB_*_TIMEOUT_MS`, `REDIS_*_TIMEOUT_MS`, and `HTTP_CONNECTION_TIMEOUT_MS`.
Their development defaults are conservative; size the database pool according
to the connection limit of the production PostgreSQL instance.

Distributed traces use OpenTelemetry. To run without a trace collector, set
`MANAGEMENT_TRACING_EXPORT_OTLP_ENABLED=false`. To export traces, set it to
`true` and set `MANAGEMENT_OPENTELEMETRY_TRACING_EXPORT_OTLP_ENDPOINT` to the
collector's complete OTLP/HTTP traces endpoint, including its path. Spring
Boot 4 defaults to HTTP transport. When no endpoint is configured, its
property-based auto-configuration does not create an OTLP span exporter, even
when export is enabled. Docker Compose forwards an optional endpoint only when
it is set. An explicitly empty endpoint is not equivalent to an absent endpoint:
when export is enabled, an empty endpoint causes startup to fail. Sampling is independent: set
`TRACING_SAMPLING_PROBABILITY` (default `1.0`) to control sampled traces;
sampling zero does not disable the exporter.
If a configured collector becomes unavailable, trace export attempts fail;
failed delivery must not be treated as guaranteed trace storage.

Migrate existing deployments from `OTLP_TRACING_ENDPOINT` to the native
`MANAGEMENT_OPENTELEMETRY_TRACING_EXPORT_OTLP_ENDPOINT`; the old variable and
`management.otlp.tracing.endpoint` no longer configure the exporter. Update
deployment environment files before upgrading; Docker Compose passes its `.env`
values to the service. The example environment disables trace export explicitly.

The OpenTelemetry starter also includes a separate Micrometer OTLP metrics
registry. Its export is controlled independently by
`MANAGEMENT_OTLP_METRICS_EXPORT_ENABLED`; it defaults to `false` in the
application and Docker Compose. Disabling trace export does not disable metrics
export or Prometheus. Enable metrics explicitly only when a collector is
configured; the registry uses its native OTLP/HTTP metrics endpoint when no
metrics endpoint is specified.
Disabling both OTLP exports leaves Micrometer Observation and Tracing,
Prometheus, JSON logging, and health probes available. Prometheus remains
protected by the platform administrator credential.

Docker Compose exposes only the API port. PostgreSQL and Redis communicate with
the application through the internal service names `db` and `redis`; access the
database for diagnostics with `docker compose exec db psql -U auth -d authdb`.

---

## 🔑 Environment Variables

Create a `.env` file in the project root.

```env
SPRING_PROFILES_ACTIVE=prod

DB_NAME=authdb
DB_URL=jdbc:postgresql://db:5432/authdb
DB_ADMIN_USER=auth_admin
DB_ADMIN_PASSWORD=<database administrator password>
DB_USER=auth_app
DB_PASSWORD=<runtime password>
FLYWAY_USER=auth_migrator
FLYWAY_PASSWORD=<migration password>

REDIS_HOST=redis
REDIS_PORT=6379
REDIS_USERNAME=auth_app
REDIS_PASSWORD=<runtime Redis password>
REDIS_ADMIN_PASSWORD=<independent Redis administrator password>
AUTH_METRICS_MEMBERSHIP_REFRESH_MS=30000
AUTH_METRICS_MEMBERSHIP_INITIAL_DELAY_MS=0

JWT_PRIVATE_KEY=<Base64 PKCS#8 RSA private key>
JWT_PUBLIC_KEY=<Base64 X.509 RSA public key>
JWT_ISSUER=https://auth.example.com
JWT_AUDIENCE=your-microservices
JWT_KEY_ID=auth-key-2026-01
JWT_EXPIRATION=900000
ADMIN_REGISTRATION_TOKEN=<long random platform administrator token>
```

`DB_URL`, `REDIS_HOST` and `REDIS_PORT` use Docker Compose internal networking.
For a local process started outside Docker, use `localhost` instead. The
application runs Flyway automatically at startup after PostgreSQL becomes healthy.

Redis uses ACL identities `auth_app` and `redis_admin`. Provide distinct, nonempty
passwords in the local `.env`; only the runtime password is passed to AuthService.
The Redis container generates a mode-600 ACL file containing password hashes in
temporary storage before starting as the `redis` user. Its authenticated health
check uses `auth_app`. The runtime is restricted to `token-blacklist:*` and
`rate-limit:*`; it cannot administer Redis. The data volume is named `redis_data`,
with AOF (`appendfsync everysec`) and RDB snapshots enabled. Redis has no
published host port. The `redis:7.4.8` tag specifies a patch version but remains
mutable unless pinned by image digest. Redis traffic inside the Compose network
does not use TLS.

For the local test environment upgrade, stop AuthService, identify the exact
existing Redis container and anonymous volume, verify that neither is shared,
then remove only those Redis resources. Start the new Redis with the named volume,
check both identities and the authenticated health check, start AuthService, and
have test clients log in again. Do not apply this discard procedure to production:
lost blacklist entries can permit acceptance of still-valid JWTs that were
previously revoked. Production upgrades require state preservation or coordinated
token invalidation. Rotating Redis credentials requires reprovisioning the ACL
file and restarting the affected services with matching runtime credentials.

The `auth.membership.pending` gauge uses an in-memory snapshot refreshed with a
Spring-managed fixed delay. Both values are milliseconds; the refresh interval
must be greater than zero and the initial delay must be zero or greater. The
default refresh interval is 30,000 ms and the default initial delay is zero. The
initial gauge value is unknown until the first successful refresh, and transient
database failures retain the last valid value. The value is eventually consistent,
can become stale during prolonged database outages, and is local to each service
instance.

---

## 🧩 Application Profiles

The application supports multiple profiles:

- `dev` → local development
- `prod` → production environment

Set the active profile using:

```env
SPRING_PROFILES_ACTIVE=prod
```

---

## 📡 API Endpoints

### 🔐 Authentication

#### Create Tenant (Platform Administrator)

```http
POST /admin/tenants
X-Admin-Token: <platform_admin_token>
```

Creates a new tenant and its initial administrator. This endpoint is not public:
the platform secret is required, the filter grants `ROLE_PLATFORM_ADMIN`, and
the security configuration also requires that role. Store the secret in a secret
manager in production. Tenant names may be repeated, but the administrator must
choose a unique slug for each tenant. Tenant names must not be blank and are
limited to 255 UTF-16 code units. Slugs must contain 1–255 lowercase ASCII
letters or digits, with single hyphens only between segments. Slugs are not
normalized or changed by the service. An existing slug, including one chosen
concurrently, returns `409 resource-conflict`. The response includes the exact
persisted slug as `tenantSlug` alongside the access and refresh tokens.

The required `slug` request field replaces automatic slug generation and is a
breaking change for previous provisioning clients; they must supply a slug.
Existing tenant slugs are not changed. Use the membership-request flow to join
an existing tenant by its slug. A tenant USER or tenant ADMIN access token alone
cannot create tenants. For example, two tenants may both be named `Empresa A`
while using distinct slugs such as `empresa-a` and `empresa-a-north`.

Example:

```json
{
  "email": "admin@empresa.com",
  "password": "Password123",
  "tenantName": "Empresa A",
  "slug": "empresa-a"
}
```

#### Login

```http
POST /auth/login
```

Authentication requires the tenant slug, email, and password.

Example:

```json
{
  "tenantSlug": "empresa-a",
  "email": "admin@empresa.com",
  "password": "Password123"
}
```

#### Refresh Token

```http
POST /auth/refresh
```

Example:

```json
{
  "refreshToken": "<refresh_token>"
}
```

#### Logout

```http
POST /auth/logout
Authorization: Bearer <access_token>
Content-Type: application/json
```

Example:

```json
{
  "refreshToken": "<refresh_token>"
}
```

Returns `204 No Content` when logout succeeds.

#### Request Membership

```http
POST /auth/membership-requests
```

Creates a pending request to join an existing tenant and returns `202 Accepted`.

```json
{
  "tenantSlug": "empresa-a",
  "email": "user@example.com",
  "password": "Password123"
}
```

#### Manage Membership Requests

Both endpoints require an access token belonging to an **ADMIN** of the current
tenant.

```http
GET /tenants/membership-requests
Authorization: Bearer <access_token>
```

```http
POST /tenants/membership-requests/{requestId}/approve
Authorization: Bearer <access_token>
```

Approving a request creates the `USER` account and returns `204 No Content`.

---

## 🔒 Protected Routes

Tenant administrators manage membership requests through
`/tenants/membership-requests`. Platform administrators create tenants through
`/admin/tenants`; both operations require their respective authentication
mechanisms.

---

## 🗄️ Database

Database schema and versioning are managed using Flyway migrations.

The PostgreSQL initialization script provisions three distinct login roles.
`DB_ADMIN_USER` administers the database and is not passed to the application
container. `FLYWAY_USER` owns the application schema and objects, runs Flyway
at application startup, and owns the separate `auth_flyway` history schema.
`DB_USER` is the datasource identity; it has only the explicit object privileges
listed below and cannot create or alter objects or access the Flyway history.
Neither application role has administrative role attributes or membership.
New tables and sequences do not automatically grant runtime access.
Flyway's per-migration callback sets the search path to `public` so existing
unqualified migrations continue to create application objects there. The
administrator preinstalls `pgcrypto` before the migrator runs.

| Object | Runtime privileges |
| --- | --- |
| `role`, `permission`, `role_permissions` | SELECT |
| `tenant`, `users`, `user_roles` | SELECT, INSERT |
| `membership_request` | SELECT, INSERT, DELETE |
| `refresh_token` | SELECT, INSERT, UPDATE |
| Sequences | None by default |

Migration V9 revokes the previous broad grants for the configured runtime role
and removes its automatic table and sequence grants. New migrations must grant
only the privileges their application operations need. For example:

```sql
CREATE TABLE public.example_record (id UUID PRIMARY KEY);
GRANT SELECT, INSERT ON TABLE public.example_record TO "${auth_runtime_role}";
```

The application validates the datasource role name before exposing it as the
Flyway placeholder; it must be a lowercase PostgreSQL identifier containing
only letters, digits, and underscores, starting with a letter or underscore.
Grant sequence privileges explicitly when a new feature actually needs them.
The V9 upgrade covers the previous AUTH-H1 layout; installations predating
AUTH-H1 require the separate, untested upgrade procedure below.

The callback runs before each migration. Transactional migration failures roll
back transactional changes; non-transactional migrations can leave partial
objects and failed history entries requiring manual investigation. Do not
automatically repair or clean the database after a failure. The PostgreSQL
Flyway configuration uses session-level advisory locks so non-transactional
statements such as `CREATE INDEX CONCURRENTLY` can run.

PostgreSQL initialization scripts run only on a fresh data directory. Existing
volumes will not be provisioned automatically. For an existing installation
with data that must be preserved, an administrator must first stop application
writes and make and verify a backup. Then provision the distinct roles and
`auth_flyway` schema, transfer ownership of the existing application objects
and the Flyway history to the migrator, grant runtime access to existing tables
and sequences, and configure the same default privileges as the initialization
script. Move the existing Flyway history table into `auth_flyway`, preserving its
rows and checksums, then verify privileges and run Flyway validation before
restarting the application with the new credentials. Do not baseline an
existing database or perform this upgrade without a tested recovery plan. This
upgrade procedure has not been tested.

The migrator credential remains available to the Spring Boot process because
Flyway runs at startup. A compromised process can therefore use it; separating
datasource credentials does not isolate the migrator from that process.

Current migrations:

- `V1__init_schema.sql`
- `V2__seed_roles_permissions.sql`
- `V3__add_multi_tenant.sql`
- `V4__associate_roles_permissions.sql`
- `V5__hash_refresh_tokens.sql`
- `V6__composite_unique_user_email_tenant.sql`
- `V7__add_membership_requests.sql`
- `V8__simplify_rbac_model.sql`
- `V9__restrict_runtime_privileges.sql`

---

## 🧪 Testing

The project includes automated unit and integration tests.

**Testing stack:**

- JUnit 5
- Spring Boot Test
- MockMvc
- Testcontainers
- PostgreSQL
- Redis

Integration tests validate:

- Authentication and authorization.
- Role-based access control.
- Refresh token rotation and reuse detection.
- Logout and token invalidation.
- Tenant isolation.
- Same email address across different tenants.
- Different email domains within the same tenant.
- Membership request and approval flow.
- Rate limiting of public authentication endpoints.
- RFC 9457 error contracts in MVC and security filters.
- JWT algorithm, issuer, audience, signature, claims, and persisted identity validation.
- Platform-admin authorization, including requests under a configured context path.
- Removal of the legacy tenant-registration route and prevention of unauthorized persistence.
- OpenAPI documentation availability without authentication.
- Stateless HTTP session behavior.

Latest verification:

```text
Tests run: 99
Failures: 0
Errors: 0
Skipped: 0

BUILD SUCCESS
```

Run the test suite using:

```bash
./mvnw clean verify
```

---

## 📁 Project Structure

```text
src/main/java/com/auth/authservice
├── config
├── controller
├── service
├── repository
├── entity
├── security
├── dto
└── exception
```

---

## 📦 Future Improvements

- OAuth2 / OpenID Connect
- API Gateway integration
- Audit logs
- Distributed tracing
- Custom tenant domains

---

## 💡 Notes

This project was designed to simulate a real-world authentication and authorization service, focusing on:

- Security best practices
- Scalable architecture
- Reusable authentication infrastructure
- SaaS multi-tenant design
- Separation of authentication and business services

---

## 👨‍💻 Author

Developed by **Arlindo Fernandes**
