package com.auth.authservice.support;

import org.testcontainers.containers.GenericContainer;
import org.testcontainers.utility.DockerImageName;
import org.testcontainers.utility.MountableFile;

public final class TestRedisContainer {
    public static final String RUNTIME_PASSWORD = "test-runtime-redis-password";
    public static final String ADMIN_PASSWORD = "test-admin-redis-password";

    private TestRedisContainer() {
    }

    public static GenericContainer<?> create() {
        GenericContainer<?> redis = new GenericContainer<>(DockerImageName.parse("redis:7.4.8"));

        redis.withExposedPorts(6379);
        configure(redis);

        return redis;
    }

    public static GenericContainer<?> createWithFixedPort(int hostPort) {
        GenericContainer<?> redis = new GenericContainer<>(DockerImageName.parse("redis:7.4.8"));

        redis.setPortBindings(java.util.List.of(hostPort + ":6379"));
        configure(redis);

        return redis;
    }

    private static GenericContainer<?> configure(GenericContainer<?> redis) {
        return redis
                .withEnv("REDIS_PASSWORD", RUNTIME_PASSWORD)
                .withEnv("REDIS_ADMIN_PASSWORD", ADMIN_PASSWORD)
                .withCopyFileToContainer(MountableFile.forHostPath("docker/redis/redis.conf"),
                        "/usr/local/etc/redis/redis.conf")
                .withCopyFileToContainer(MountableFile.forHostPath("docker/redis/provision-acl.sh"),
                        "/usr/local/bin/provision-acl.sh")
                .withCommand("/bin/sh", "/usr/local/bin/provision-acl.sh");
    }

    public static void flushDb(GenericContainer<?> redis) throws Exception {
        var result = redis.execInContainer("sh", "-c",
                "REDISCLI_AUTH=\"$REDIS_ADMIN_PASSWORD\" redis-cli --user redis_admin FLUSHDB");
        if (result.getExitCode() != 0 || !result.getStdout().trim().equals("OK")) {
            throw new IllegalStateException("Unable to clear isolated test Redis");
        }
    }

    public static String keys(GenericContainer<?> redis, String pattern) throws Exception {
        var result = redis.execInContainer("sh", "-c",
                "REDISCLI_AUTH=\"$REDIS_ADMIN_PASSWORD\" redis-cli --user redis_admin KEYS \"$1\"", "sh", pattern);
        if (result.getExitCode() != 0)
            throw new IllegalStateException("Unable to inspect isolated test Redis");
        return result.getStdout();
    }

    public static void denyBlacklistSet(GenericContainer<?> redis) throws Exception {
        denyRuntimePermission(redis, "set");
    }

    public static void denyRuntimePermission(GenericContainer<?> redis, String permission) throws Exception {
        if (!java.util.Set.of("set", "exists", "eval", "evalsha", "incr", "expire", "info").contains(permission)) {
            throw new IllegalArgumentException("Unknown Redis permission");
        }
        var blacklist = new java.util.ArrayList<>(java.util.List.of("+set", "+exists"));
        var rate = new java.util.ArrayList<>(java.util.List.of("+incr", "+expire", "+eval", "+evalsha"));
        blacklist.remove("+" + permission);
        rate.remove("+" + permission);
        String info = permission.equals("info") ? "" : " +info";
        setRuntimeAcl(redis, info, String.join(" ", blacklist), "~token-blacklist:*",
                String.join(" ", rate), "~rate-limit:*");
    }

    public static void denyRuntimeNamespace(GenericContainer<?> redis, String namespace) throws Exception {
        if (!java.util.Set.of("blacklist", "rate-limit").contains(namespace)) {
            throw new IllegalArgumentException("Unknown Redis namespace");
        }
        setRuntimeAcl(redis, " +info", "+set +exists",
                namespace.equals("blacklist") ? "~denied-blacklist:*" : "~token-blacklist:*",
                "+incr +expire +eval +evalsha",
                namespace.equals("rate-limit") ? "~denied-rate-limit:*" : "~rate-limit:*");
    }

    private static void setRuntimeAcl(GenericContainer<?> redis, String info, String blacklistCommands,
            String blacklistPattern, String rateCommands, String ratePattern) throws Exception {
        byte[] digest = java.security.MessageDigest.getInstance("SHA-256")
                .digest(RUNTIME_PASSWORD.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        String hash = java.util.HexFormat.of().formatHex(digest);
        var result = redis.execInContainer("sh", "-c",
                "REDISCLI_AUTH=\"$REDIS_ADMIN_PASSWORD\" redis-cli --user redis_admin ACL SETUSER auth_app "
                        + "reset on '#" + hash + "' resetkeys -@all +ping" + info + " "
                        + "'(" + blacklistCommands + " " + blacklistPattern + ")' "
                        + "'(" + rateCommands + " " + ratePattern + ")'");
        if (result.getExitCode() != 0 || !result.getStdout().trim().equals("OK")) {
            throw new IllegalStateException("Unable to restrict isolated test Redis");
        }
    }

    public static void invalidateRuntimeCredentials(GenericContainer<?> redis) throws Exception {
        byte[] digest = java.security.MessageDigest.getInstance("SHA-256")
                .digest("incorrect-test-password".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        String hash = java.util.HexFormat.of().formatHex(digest);
        var result = redis.execInContainer("sh", "-c",
                "REDISCLI_AUTH=\"$REDIS_ADMIN_PASSWORD\" redis-cli --user redis_admin ACL SETUSER auth_app resetpass '#"
                        + hash + "'");
        if (result.getExitCode() != 0 || !result.getStdout().trim().equals("OK")) {
            throw new IllegalStateException("Unable to invalidate isolated test Redis credentials");
        }
        var killed = redis.execInContainer("sh", "-c",
                "REDISCLI_AUTH=\"$REDIS_ADMIN_PASSWORD\" redis-cli --user redis_admin CLIENT KILL USER auth_app");
        if (killed.getExitCode() != 0) {
            throw new IllegalStateException("Unable to disconnect isolated test Redis clients");
        }
    }

    public static void restoreAcl(GenericContainer<?> redis) throws Exception {
        var result = redis.execInContainer("sh", "-c",
                "REDISCLI_AUTH=\"$REDIS_ADMIN_PASSWORD\" redis-cli --user redis_admin ACL LOAD");
        if (result.getExitCode() != 0 || !result.getStdout().trim().equals("OK")) {
            throw new IllegalStateException("Unable to restore isolated test Redis ACL");
        }
    }
}
