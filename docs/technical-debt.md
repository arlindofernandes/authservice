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

These are correlated shutdown symptoms with more than one involved component; they
are not marked resolved and are reserved for AUTH-H4. The current evidence does not
prove that every Lettuce or Netty message causes the Surefire timeout.
