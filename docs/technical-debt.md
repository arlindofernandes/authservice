# Technical Debt Register

## AUTH-REDIS-01 — Cross-store logout consistency

PostgreSQL refresh-token revocation and Redis access-token blacklisting do not share
an atomic transaction. A failed Redis write rolls back the PostgreSQL transaction,
but a PostgreSQL commit failure after a successful Redis write can leave the stores
temporarily inconsistent. Clients must treat a non-204 logout response as incomplete.

## AUTH-REDIS-02 — Revocation durability

Redis persistence uses AOF with `appendfsync everysec` and RDB snapshots. A crash can
still lose recent writes, including blacklist entries. Production recovery must either
preserve Redis state or coordinate token invalidation.

## AUTH-REDIS-03 — Redis transport security

The local Compose network does not use TLS for Redis traffic. Production deployments
must provide network isolation and transport protection appropriate to their threat
model.

## AUTH-REDIS-04 — Production secret management

Compose injects both Redis passwords as container environment variables. Operators
with access to Docker metadata may read them. Production deployments should use a
dedicated secret-delivery mechanism and restrict Docker host access.

## AUTH-REDIS-05 — Lua execution scope

Redis ACL selectors constrain commands and key patterns, but cannot restrict `EVAL`
to the exact application script content. The runtime identity therefore retains the
minimum script commands and namespaces required by the current rate-limit workflow.

## AUTH-OBS-01 — Observability and shutdown lifecycle

W1 and W2 reproduced the pre-existing Surefire warning after the fork waited 30
seconds during shutdown. Thread dumps and logs show that closing the OTLP metrics
registry can evaluate the `auth.membership.pending` gauge while Spring is closing
Hikari pools, causing PostgreSQL connection waits and OTLP metrics publication
failures. The same runs also emitted Netty listener-notification errors, Lettuce
reconnection messages, and one duplicate OTLP publication message during shutdown.

AUTH-H4.1 decouples gauge evaluation from database I/O. `auth.membership.pending`
now reads an in-memory snapshot and is refreshed by a Spring-managed fixed-delay
task (30 seconds by default). The snapshot starts as unknown (`NaN`), stores the
latest successful count, and retains that value when a refresh fails. Unit tests
verify that gauge reads do not call the repository and that transient failures do
not erase the last valid value. The scheduled refresh is managed by Spring and is
cancelled with the application context; it does not create an unmanaged executor.

This removes the confirmed JDBC call from gauge evaluation and from final registry
publication. AUTH-OBS-01 is not marked resolved: Surefire, OTLP publication,
Hikari, Netty, and Lettuce symptoms require further lifecycle investigation, and
the eventual snapshot can become stale when PostgreSQL remains unavailable.
The current evidence does not prove that every Lettuce or Netty message causes the
Surefire timeout.

AUTH-H4.2 review confirmed that the native Micrometer OTLP metrics registry was
enabled by the previous Compose default even when no collector was configured,
which caused connection attempts to the native localhost metrics endpoint. The
application and Compose defaults now disable OTLP metrics export; metrics and
tracing remain independently activatable with native Spring Boot properties.
Prometheus, Actuator, and internal observation remain enabled. Collector-backed
export and shutdown behavior remain operational concerns when either exporter is
explicitly enabled.

AUTH-H4.2-R runtime review found that the currently running `authservice:dev`
image was created before the H4.2 working-tree changes (`sha256:4e1560b0...`).
Its effective environment still has `MANAGEMENT_OTLP_METRICS_EXPORT_ENABLED=true`,
so the container attempts to publish to the default `http://localhost:4318/v1/metrics`
receiver. This is stale deployment state, not evidence against the current
opt-in configuration. The Java process is running and listens on container port
8080; all five inspected endpoints return HTTP 200 from inside the container.
Host access to the published `127.0.0.1:8080` port returns connection refused in
the current Docker Desktop environment, while the database and Redis containers
are healthy. No restart or redeployment was performed.

The Micrometer version resolved by Spring Boot 4.0.9 protects
`PushMeterRegistry.publishSafelyOrSkipIfInProgress()` with a semaphore. The
`Publishing is already in progress. Skipping duplicate call to publish().`
warning is emitted when a scheduled publication overlaps another publication;
the duplicate call is skipped rather than running concurrently. On close, the
registry stops its scheduler, attempts a final publish, and waits for an
in-flight publication. The warning therefore indicates serialized publication
and a skipped duplicate attempt, not a second registry or application data
corruption. The working tree has no manual registry close or duplicate registry
construction. This shutdown concern remains unresolved when export is explicitly
enabled and is not marked resolved here.

AUTH-H4.3 lifecycle validation confirms that Spring owns the relevant shutdown
resources. The application uses graceful web-server shutdown with a 20-second
per-phase timeout, Spring-managed scheduling, JPA/Hibernate `ddl-auto=validate`,
and framework-managed `EntityManagerFactory` and `HikariDataSource` destruction.
There are no application `@PreDestroy`, `DisposableBean`, `SmartLifecycle`, or
manual shutdown callbacks. Test logs show the EntityManagerFactory closing before
Hikari reports `Shutdown initiated` and `Shutdown completed`; the full suite
completed without a Surefire forced-shutdown message.

The effective HikariCP version is 7.0.2. The application explicitly configures
maximum pool size (10), minimum idle (2), connection timeout (5,000 ms),
validation timeout (3,000 ms), and max lifetime (1,800,000 ms). Idle timeout,
keepalive, initialization-fail timeout, and leak detection retain Hikari defaults
(600,000 ms, disabled, provider default, and disabled respectively). A connection
acquisition timeout does not bound SQL execution time, and no evidence in this
run shows a JDBC operation blocking shutdown.

AUTH-H4.1 remains effective: gauge evaluation reads only the in-memory snapshot,
while the refresh task is scheduled by Spring and future executions are cancelled
with the context. The test suite contains no evidence of a repository call caused
by gauge publication during shutdown. An update already in progress can still
finish its repository call before datasource destruction; its duration is not
bounded by Hikari `connectionTimeout`, which remains a documented residual risk.

The 195-test AUTH-H4.3 run reproduced no Hikari validation warning, SQLState
08001, connection-acquisition timeout, or Surefire forced shutdown. Redis health
failures, Lettuce reconnects, Netty rejected listener notifications, and the
expected AuthMetrics failure-retention warning came from negative or isolated
test scenarios and remain reserved for their respective lifecycle work. The
owner-confirmed host liveness and readiness HTTP 200 results are preserved as
the operational evidence for the independent environment.

AUTH-H4.4 Lettuce/Netty review resolved the ownership question without a
production defect. Spring Boot creates and destroys the application
`LettuceConnectionFactory`, shared client connections, and the associated Netty
resources. Production code does not construct `RedisClient`, `ClientResources`,
`EventLoopGroup`, or custom executors. The isolated ACL integration test is the
only manual factory construction and calls `factory.destroy()` in `finally` for
each client lifecycle test; Testcontainers owns its Redis containers.

The effective Redis stack is Spring Data Redis 4.0.8, Lettuce 6.8.2.RELEASE,
Netty 4.2.19.Final, Reactor Core 3.8.8, and Testcontainers 1.21.4. The runtime
uses Spring's auto-configured connection factory, automatic reconnect, a 3,000 ms
connect timeout, and a 2,000 ms command timeout. No Commons Pool client pooling,
custom `ClientResources`, or manual shutdown timeout is configured.

The H4.4 full run produced 32 `Failed to submit a listener notification task`
messages (Netty `RejectedExecutionException`) and 13 Lettuce `ConnectionWatchdog`
reconnection failures. They occurred in tests that deliberately stop Redis,
invalidate credentials, restart a container, or close an isolated context while
channels are failing. They are expected negative-test/recovery behavior and a
transient shutdown race in test infrastructure, not evidence of a production
resource leak. Two Redis health warnings likewise came from invalid-credential
negative coverage. No orphan client, executor, event loop, or persistent
reconnection was found, and fail-closed HTTP 503 behavior remained covered.

AUTH-H4.4 completed with 195 tests, zero failures/errors/skips, BUILD SUCCESS,
and no Surefire forced-shutdown message. No code, dependency, Redis ACL, timeout,
or reconnection setting was changed. AUTH-OBS-01 remains an open, non-blocking
P2 after the completed AUTH-H4.5 review; the remaining Lettuce/Netty messages
are limited to controlled negative-test teardown and do not justify global
warning suppression or artificial shutdown ordering.

AUTH-H4.5 operational contract for gastely-infra:

- Required runtime: Redis `7.4.8` (the Compose tag currently used; pin by digest
  in infrastructure when supply-chain immutability is required).
- Required application variables: `REDIS_HOST`, `REDIS_PORT`, `REDIS_USERNAME`,
  and `REDIS_PASSWORD`. The runtime identity is `auth_app`; the password is
  required and must not equal the administrator password.
- Required provisioning variable: `REDIS_ADMIN_PASSWORD`, supplied only to the
  Redis provisioning process. The administrator identity is `redis_admin` and
  is not passed to AuthService.
- Required ACL behavior: anonymous access disabled; `auth_app` may use `PING`,
  `INFO`, blacklist `SET`/`EXISTS` under `token-blacklist:*`, and the rate-limit
  Lua commands `INCR`/`EXPIRE`/`EVAL`/`EVALSHA` under `rate-limit:*`. Administrative
  commands belong only to `redis_admin`.
- Provisioning: generate the ACL file before Redis starts, using SHA-256 password
  hashes in a mode-600 temporary file outside the data volume, then start Redis
  with that ACL file. The authenticated healthcheck uses `auth_app` and `PING`.
- Persistence: retain the Redis data volume; AOF uses `appendfsync everysec`, RDB
  snapshots are enabled, and `maxmemory-policy noeviction` is required for the
  current security-state semantics.
- Network: AuthService must reach Redis through the private Compose/service
  network (`redis:6379` by default); Redis must not be published to the host.
- Timeouts and recovery: connect timeout defaults to 3,000 ms, command timeout
  to 2,000 ms, and Lettuce automatic reconnect remains enabled. Redis-dependent
  authentication, blacklist, and rate limiting fail closed and return the
  documented HTTP 503 problem responses when access cannot be completed.
- Startup dependency: AuthService starts after the authenticated Redis healthcheck
  and PostgreSQL healthcheck succeed. Liveness remains process-only; readiness
  includes Redis and PostgreSQL.
- Secrets: deliver runtime and administrator passwords independently through the
  infrastructure secret mechanism; never commit them, expose them in logs, or
  inject the administrator password into AuthService.
- Limitations: Redis traffic inside the local Compose network is not TLS-protected;
  the ACL selector cannot constrain arbitrary Lua content beyond command/key
  permissions; the Redis image tag remains mutable unless infrastructure pins a
  digest.
