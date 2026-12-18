package com.auth.authservice.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.micrometer.tracing.opentelemetry.autoconfigure.otlp.OtlpTracingAutoConfiguration;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.core.env.SystemEnvironmentPropertySource;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import io.opentelemetry.sdk.trace.export.SpanExporter;

class ComposeOtlpConfigurationTest {
    private static final String ENDPOINT = "MANAGEMENT_OPENTELEMETRY_TRACING_EXPORT_OTLP_ENDPOINT";
    private static final Duration COMPOSE_TIMEOUT = Duration.ofSeconds(15);

    private record ProcessResult(byte[] output, int exitCode) {}

    private ProcessResult runProcess(ProcessBuilder builder, Duration timeout)
            throws IOException, InterruptedException, TimeoutException {
        Path outputFile = Files.createTempFile("auth-compose-config-", ".json");
        Process child = null;
        try {
            builder.redirectErrorStream(true).redirectOutput(outputFile.toFile());
            child = builder.start();
            child.getOutputStream().close();
            if (!child.waitFor(timeout.toMillis(), TimeUnit.MILLISECONDS)) {
                throw new TimeoutException("External process exceeded its time limit");
            }
            return new ProcessResult(Files.readAllBytes(outputFile), child.exitValue());
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            throw exception;
        } finally {
            if (child != null && child.isAlive()) {
                child.descendants().forEach(ProcessHandle::destroyForcibly);
                child.destroyForcibly();
                child.onExit().orTimeout(2, TimeUnit.SECONDS).exceptionally(ignored -> null).join();
            }
            Files.deleteIfExists(outputFile);
        }
    }

    private JsonNode compose(String enabled, String endpoint) throws Exception {
        ProcessBuilder process = new ProcessBuilder("docker", "compose", "--env-file", "/dev/null", "config",
                "--format", "json");
        Map<String, String> env = process.environment();
        for (String name : new String[] { "DB_ADMIN_USER", "DB_ADMIN_PASSWORD", "DB_USER", "DB_PASSWORD", "FLYWAY_USER",
                "FLYWAY_PASSWORD", "DB_URL", "JWT_PRIVATE_KEY", "JWT_PUBLIC_KEY", "JWT_ISSUER", "JWT_AUDIENCE",
                "JWT_KEY_ID", "JWT_EXPIRATION", "ADMIN_REGISTRATION_TOKEN", "REDIS_PASSWORD",
                "REDIS_ADMIN_PASSWORD" }) {
            env.put(name, "test-value");
        }
        env.put("MANAGEMENT_TRACING_EXPORT_OTLP_ENABLED", enabled);
        env.put("MANAGEMENT_OTLP_METRICS_EXPORT_ENABLED", "false");
        env.remove(ENDPOINT);
        if (endpoint != null)
            env.put(ENDPOINT, endpoint);
        ProcessResult result = runProcess(process, COMPOSE_TIMEOUT);
        assertThat(result.exitCode()).isZero();
        JsonNode environment = new ObjectMapper().readTree(result.output()).path("services").path("auth-service")
                .path("environment");
        assertThat(environment.has("DB_ADMIN_PASSWORD")).isFalse();
        assertThat(environment.has("DB_ADMIN_USER")).isFalse();
        assertThat(environment.has("REDIS_ADMIN_PASSWORD")).isFalse();
        assertThat(environment.path("MANAGEMENT_OTLP_METRICS_EXPORT_ENABLED").asText()).isEqualTo("false");
        return environment;
    }

    private void verify(JsonNode environment, boolean expectFailure, boolean expectExporter) {
        Map<String, Object> values = new HashMap<>();
        environment.properties().forEach(entry -> {
            if (!entry.getValue().isNull())
                values.put(entry.getKey(), entry.getValue().asText());
        });
        new ApplicationContextRunner().withConfiguration(AutoConfigurations.of(OtlpTracingAutoConfiguration.class))
                .withInitializer(context -> {
                    context.getEnvironment().getPropertySources().remove("systemEnvironment");
                    context.getEnvironment().getPropertySources()
                            .addFirst(new SystemEnvironmentPropertySource("composeTest", values));
                })
                .run(context -> {
                    if (expectFailure)
                        assertThat(context).hasFailed();
                    else {
                        assertThat(context).hasNotFailed();
                        if (expectExporter)
                            assertThat(context).hasSingleBean(SpanExporter.class);
                        else
                            assertThat(context).doesNotHaveBean(SpanExporter.class);
                    }
                });
    }

    @Test
    void composePreservesAbsentEmptyAndConfiguredEndpoints() throws Exception {
        JsonNode disabled = compose("false", null);
        assertThat(disabled.path(ENDPOINT).isNull()).isTrue();
        verify(disabled, false, false);
        JsonNode enabled = compose("true", null);
        assertThat(enabled.path(ENDPOINT).isNull()).isTrue();
        verify(enabled, false, false);
        JsonNode configured = compose("true", "http://127.0.0.1:4318/v1/traces");
        assertThat(configured.path(ENDPOINT).asText()).isEqualTo("http://127.0.0.1:4318/v1/traces");
        verify(configured, false, true);
        JsonNode empty = compose("true", "");
        assertThat(empty.path(ENDPOINT).asText()).isEmpty();
        verify(empty, true, false);
    }

    @Test
    void processResultPreservesNonzeroExitCode() throws Exception {
        assertThat(runProcess(new ProcessBuilder("sh", "-c", "exit 7"), Duration.ofSeconds(2)).exitCode())
                .isEqualTo(7);
    }

    @Test
    void processTimeoutTerminatesTheChild() {
        assertThatThrownBy(() -> runProcess(new ProcessBuilder("sh", "-c", "exec sleep 30"),
                Duration.ofMillis(100))).isInstanceOf(TimeoutException.class);
    }

    @Test
    void interruptionIsPreserved() {
        Thread.currentThread().interrupt();
        try {
            assertThatThrownBy(() -> runProcess(new ProcessBuilder("sh", "-c", "exec sleep 30"),
                    Duration.ofSeconds(2))).isInstanceOf(InterruptedException.class);
            assertThat(Thread.currentThread().isInterrupted()).isTrue();
        } finally {
            Thread.interrupted();
        }
    }
}
