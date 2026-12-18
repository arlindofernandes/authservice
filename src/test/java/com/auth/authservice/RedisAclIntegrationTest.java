package com.auth.authservice;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;

import org.junit.jupiter.api.Test;
import org.springframework.data.redis.connection.RedisStandaloneConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceClientConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import com.auth.authservice.security.RateLimitService;
import com.auth.authservice.service.TokenBlacklistService;
import com.auth.authservice.support.TestRedisContainer;
import com.github.dockerjava.api.model.Bind;
import com.github.dockerjava.api.model.Volume;

@Testcontainers
class RedisAclIntegrationTest {
    @Container
    final GenericContainer<?> REDIS = TestRedisContainer.createWithFixedPort(availablePort());

    private static int availablePort() {
        try (var socket = new java.net.ServerSocket(0)) {
            return socket.getLocalPort();
        } catch (java.io.IOException exception) {
            throw new IllegalStateException("Unable to reserve an isolated Redis test port", exception);
        }
    }

    private String cli(String role, String command) throws Exception {
        String password = role.equals("redis_admin") ? "$REDIS_ADMIN_PASSWORD" : "$REDIS_PASSWORD";
        var result = REDIS.execInContainer("sh", "-c", "REDISCLI_AUTH=\"" + password
                + "\" redis-cli --raw --user " + role + " " + command);
        return result.getStdout().trim() + result.getStderr().trim();
    }

    @Test
    void rejectsAnonymousAccessAndUnauthorizedCommands() throws Exception {
        assertThat(REDIS.execInContainer("redis-cli", "PING").getStdout()).contains("NOAUTH");
        assertThat(REDIS.execInContainer("redis-cli", "AUTH", "default", "invalid").getStdout()).contains("WRONGPASS");
        assertThat(cli("auth_app", "PING")).isEqualTo("PONG");
        assertThat(cli("redis_admin", "PING")).isEqualTo("PONG");
        assertThat(REDIS.execInContainer("sh", "-c",
                "REDISCLI_AUTH=incorrect redis-cli --user auth_app ping | grep -qx PONG").getExitCode()).isNotZero();
        for (String denied : new String[] { "FLUSHDB", "FLUSHALL", "CONFIG GET save", "ACL USERS",
                "KEYS *", "SCAN 0", "MODULE LIST", "SET rate-limit:denied x",
                "INCR token-blacklist:denied", "SET other:denied x", "GET other:denied" }) {
            assertThat(cli("auth_app", denied)).as(denied).contains("NOPERM");
        }
        assertThat(cli("auth_app", "EVAL \"return redis.call('FLUSHDB')\" 1 rate-limit:denied"))
                .contains("ACL failure in script");
        assertThat(cli("auth_app", "EVAL \"return redis.call('INCR', KEYS[1])\" 1 other:denied"))
                .contains("NOPERM");
    }

    @Test
    void runsRuntimeServicesAndRecoversAofAfterRestartAndRecreation() throws Exception {
        var configuration = new RedisStandaloneConfiguration(REDIS.getHost(), REDIS.getMappedPort(6379));
        configuration.setUsername("auth_app");
        configuration.setPassword(TestRedisContainer.RUNTIME_PASSWORD);
        configuration.setDatabase(0);
        var clientConfiguration = LettuceClientConfiguration.builder().commandTimeout(Duration.ofSeconds(2)).build();
        var factory = new LettuceConnectionFactory(configuration, clientConfiguration);
        factory.afterPropertiesSet();
        try {
            var template = new StringRedisTemplate(factory);
            template.afterPropertiesSet();
            var blacklist = new TokenBlacklistService(template);
            blacklist.blacklistToken("synthetic-revoked-token", 3_600_000);
            assertThat(blacklist.isBlacklisted("synthetic-revoked-token")).isTrue();
            assertThat(blacklist.isBlacklisted("synthetic-unlisted-token")).isFalse();
            var rateLimit = new RateLimitService(template);
            assertThat(rateLimit.isAllowed("login", "127.0.0.98", 2, Duration.ofHours(1))).isTrue();
            assertThat(rateLimit.isAllowed("login", "127.0.0.98", 2, Duration.ofHours(1))).isTrue();
            assertThat(rateLimit.isAllowed("login", "127.0.0.98", 2, Duration.ofHours(1))).isFalse();
            assertThat(rateLimit.isAllowed("refresh", "127.0.0.98", 2, Duration.ofHours(1))).isTrue();
            assertThat(new org.springframework.boot.data.redis.health.DataRedisHealthIndicator(factory)
                    .health().getStatus().getCode()).isEqualTo("UP");
        } finally {
            factory.destroy();
        }
        assertThat(cli("redis_admin", "TTL rate-limit:login:127.0.0.98")).isNotEqualTo("-1");
        assertThat(cli("redis_admin", "SET token-blacklist:expired expired PX 100")).isEqualTo("OK");
        for (int attempt = 0; attempt < 100
                && !cli("redis_admin", "EXISTS token-blacklist:expired").equals("0"); attempt++) {
            Thread.sleep(25);
        }
        assertThat(cli("redis_admin", "EXISTS token-blacklist:expired")).isEqualTo("0");
        DockerClientFactory.instance().client().restartContainerCmd(REDIS.getContainerId()).exec();
        assertThat(cli("redis_admin", "GET rate-limit:login:127.0.0.98")).isEqualTo("3");
        assertThat(Long.parseLong(cli("redis_admin", "TTL rate-limit:login:127.0.0.98"))).isPositive();
        assertThat(Long.parseLong(cli("redis_admin", "TTL rate-limit:refresh:127.0.0.98"))).isPositive();
        assertThat(cli("redis_admin", "EXISTS token-blacklist:expired")).isEqualTo("0");
        assertThat(cli("redis_admin", "BGREWRITEAOF")).contains("Background append only file rewriting started");
        String rewriteStatus = "";
        for (int attempt = 0; attempt < 50; attempt++) {
            rewriteStatus = cli("redis_admin", "INFO persistence");
            if (rewriteStatus.contains("aof_rewrite_in_progress:0")
                    && rewriteStatus.contains("aof_last_bgrewrite_status:ok"))
                break;
            Thread.sleep(100);
        }
        assertThat(rewriteStatus).contains("aof_rewrite_in_progress:0", "aof_last_bgrewrite_status:ok");
        DockerClientFactory.instance().client().restartContainerCmd(REDIS.getContainerId()).exec();
        assertThat(cli("redis_admin", "GET rate-limit:login:127.0.0.98")).isEqualTo("3");
        assertThat(Long.parseLong(cli("redis_admin", "TTL rate-limit:login:127.0.0.98"))).isPositive();
        assertThat(cli("auth_app", "PING")).isEqualTo("PONG");
        assertThat(REDIS.execInContainer("redis-cli", "PING").getStdout()).contains("NOAUTH");
        assertThat(REDIS.getLogs()).doesNotContain("NOPERM ACLs rules changed");

        String dataVolume = REDIS.getContainerInfo().getMounts().stream()
                .filter(mount -> "/data".equals(mount.getDestination().getPath()))
                .map(mount -> mount.getName()).findFirst().orElseThrow();
        DockerClientFactory.instance().client().stopContainerCmd(REDIS.getContainerId()).exec();
        try (GenericContainer<?> recreated = TestRedisContainer.create().withCreateContainerCmdModifier(
                command -> command.getHostConfig().withBinds(new Bind(dataVolume, new Volume("/data"))))) {
            recreated.start();
            var restored = recreated.execInContainer("sh", "-c",
                    "REDISCLI_AUTH=\"$REDIS_ADMIN_PASSWORD\" redis-cli --raw --user redis_admin GET rate-limit:login:127.0.0.98");
            assertThat(restored.getStdout().trim()).isEqualTo("3");
            var ttl = recreated.execInContainer("sh", "-c",
                    "REDISCLI_AUTH=\"$REDIS_ADMIN_PASSWORD\" redis-cli --raw --user redis_admin TTL rate-limit:login:127.0.0.98");
            assertThat(Long.parseLong(ttl.getStdout().trim())).isPositive();
            assertThat(recreated.execInContainer("redis-cli", "PING").getStdout()).contains("NOAUTH");
            assertThat(recreated.getLogs()).doesNotContain("NOPERM ACLs rules changed");
        }
    }

    @Test
    void reconnectsExistingLettuceClientAfterInterruptionAndRestart() throws Exception {
        var configuration = new RedisStandaloneConfiguration(REDIS.getHost(), REDIS.getMappedPort(6379));
        configuration.setUsername("auth_app");
        configuration.setPassword(TestRedisContainer.RUNTIME_PASSWORD);
        var clientConfiguration = LettuceClientConfiguration.builder().commandTimeout(Duration.ofSeconds(2)).build();
        var factory = new LettuceConnectionFactory(configuration, clientConfiguration);
        factory.afterPropertiesSet();
        try {
            var template = new StringRedisTemplate(factory);
            template.afterPropertiesSet();
            var blacklist = new TokenBlacklistService(template);
            var rateLimit = new RateLimitService(template);
            blacklist.blacklistToken("synthetic-reconnect-token", 3_600_000);
            assertThat(rateLimit.isAllowed("login", "127.0.0.97", 100, Duration.ofMinutes(1))).isTrue();
            assertThat(cli("redis_admin", "CLIENT KILL USER auth_app")).isNotEqualTo("0");
            assertReconnects(blacklist, rateLimit, factory);
            int hostPort = REDIS.getMappedPort(6379);
            DockerClientFactory.instance().client().restartContainerCmd(REDIS.getContainerId()).exec();
            assertThat(REDIS.getMappedPort(6379)).isEqualTo(hostPort);
            assertThat(cli("auth_app", "PING")).isEqualTo("PONG");
            assertReconnects(blacklist, rateLimit, factory);
        } finally {
            factory.destroy();
        }
    }

    private static void assertReconnects(TokenBlacklistService blacklist, RateLimitService rateLimit,
            LettuceConnectionFactory factory) throws InterruptedException {
        boolean recovered = false;
        for (int attempt = 0; attempt < 30; attempt++) {
            try {
                recovered = blacklist.isBlacklisted("synthetic-reconnect-token")
                        && rateLimit.isAllowed("login", "127.0.0.97", 100, Duration.ofMinutes(1))
                        && new org.springframework.boot.data.redis.health.DataRedisHealthIndicator(factory)
                                .health().getStatus().getCode().equals("UP");
                if (recovered)
                    break;
            } catch (org.springframework.dao.DataAccessException exception) {
                // The existing connection can be briefly unavailable during restart.
            }
            Thread.sleep(100);
        }
        assertThat(recovered).isTrue();
    }
}
