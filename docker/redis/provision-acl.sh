#!/bin/sh
set -eu

: "${REDIS_PASSWORD:?REDIS_PASSWORD is required}"
: "${REDIS_ADMIN_PASSWORD:?REDIS_ADMIN_PASSWORD is required}"
[ "$REDIS_PASSWORD" != "$REDIS_ADMIN_PASSWORD" ] || { echo 'Redis credentials must differ' >&2; exit 1; }

umask 077
mkdir -p /run/redis-acl
chmod 755 /run/redis-acl
runtime_hash=$(printf '%s' "$REDIS_PASSWORD" | sha256sum | cut -d ' ' -f 1)
admin_hash=$(printf '%s' "$REDIS_ADMIN_PASSWORD" | sha256sum | cut -d ' ' -f 1)
temporary_acl=$(mktemp /run/redis-acl/users.XXXXXX)
trap 'rm -f "$temporary_acl"' EXIT HUP INT TERM
{
    printf 'user default off resetkeys -@all +multi +exec +incr +pexpireat ~rate-limit:*\n'
    printf 'user redis_admin on #%s ~* +@all\n' "$admin_hash"
    printf 'user auth_app on #%s resetkeys -@all +ping +info (+set +exists ~token-blacklist:*) (+incr +expire +eval +evalsha ~rate-limit:*)\n' "$runtime_hash"
} > "$temporary_acl"
chown redis:redis "$temporary_acl"
chmod 600 "$temporary_acl"
mv -f "$temporary_acl" /run/redis-acl/users.acl
trap - EXIT HUP INT TERM
unset REDIS_ADMIN_PASSWORD admin_hash runtime_hash
exec docker-entrypoint.sh redis-server /usr/local/etc/redis/redis.conf
