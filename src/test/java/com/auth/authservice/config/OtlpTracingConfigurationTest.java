package com.auth.authservice.config;

import com.sun.net.httpserver.HttpServer;
import io.micrometer.core.instrument.Clock;
import io.micrometer.registry.otlp.OtlpConfig;
import io.micrometer.registry.otlp.OtlpMeterRegistry;
import io.opentelemetry.exporter.otlp.http.trace.OtlpHttpSpanExporter;
import io.opentelemetry.sdk.trace.SdkTracerProvider;
import io.opentelemetry.sdk.trace.export.SimpleSpanProcessor;
import io.opentelemetry.sdk.trace.export.SpanExporter;
import io.opentelemetry.sdk.trace.data.SpanData;
import io.opentelemetry.sdk.common.CompletableResultCode;
import java.util.Collection;
import java.net.InetSocketAddress;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.boot.micrometer.tracing.opentelemetry.autoconfigure.otlp.OtlpTracingAutoConfiguration;
import org.springframework.boot.micrometer.tracing.opentelemetry.autoconfigure.otlp.OtlpTracingProperties;
import org.springframework.boot.micrometer.metrics.autoconfigure.export.otlp.OtlpMetricsExportAutoConfiguration;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.core.env.SystemEnvironmentPropertySource;
import org.springframework.core.io.ClassPathResource;

import static org.assertj.core.api.Assertions.assertThat;

class OtlpTracingConfigurationTest {
    private ApplicationContextRunner runner(Map<String, Object> environment) {
        return new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(OtlpTracingAutoConfiguration.class))
                .withInitializer(context -> {
                    context.getEnvironment().setActiveProfiles("prod");
                    context.getEnvironment().getPropertySources().addFirst(
                            new SystemEnvironmentPropertySource("testEnvironment", environment));
                    try {
                        var yaml = new YamlPropertySourceLoader();
                        context.getEnvironment().getPropertySources().addLast(
                                yaml.load("prod", new ClassPathResource("application-prod.yml")).getFirst());
                        context.getEnvironment().getPropertySources().addLast(
                                yaml.load("application", new ClassPathResource("application.yaml")).getFirst());
                    } catch (Exception ex) {
                        throw new IllegalStateException(ex);
                    }
                });
    }

    @Test
    void disabledExporterDoesNotDependOnAnEndpointOrSampling() {
        runner(Map.of("MANAGEMENT_TRACING_EXPORT_OTLP_ENABLED", "false",
                "TRACING_SAMPLING_PROBABILITY", "0.25")).run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context).doesNotHaveBean(SpanExporter.class);
            assertThat(context.getEnvironment().getProperty("management.tracing.sampling.probability"))
                    .isEqualTo("0.25");
        });
    }

    @Test
    void enabledWithoutEndpoint() {
        runner(Map.of("MANAGEMENT_TRACING_EXPORT_OTLP_ENABLED", "true")).run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context).doesNotHaveBean(SpanExporter.class);
        });
    }

    @Test
    void legacyPropertyDoesNotConfigureTheExporter() {
        runner(Map.of("OTLP_TRACING_ENDPOINT", "http://127.0.0.1:4318/v1/traces"))
                .withPropertyValues("management.otlp.tracing.endpoint=${OTLP_TRACING_ENDPOINT}")
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).doesNotHaveBean(SpanExporter.class);
                });
    }

    @Test
    void traceSwitchDoesNotDisableOtlpMetrics() {
        runner(Map.of("MANAGEMENT_TRACING_EXPORT_OTLP_ENABLED", "false",
                "MANAGEMENT_OTLP_METRICS_EXPORT_ENABLED", "true"))
                .withBean(Clock.class, () -> Clock.SYSTEM)
                .withConfiguration(AutoConfigurations.of(OtlpMetricsExportAutoConfiguration.class))
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).doesNotHaveBean(SpanExporter.class);
                    assertThat(context).hasSingleBean(OtlpMeterRegistry.class);
                    assertThat(context.getBean(OtlpConfig.class).url()).isNotBlank();
                });
    }

    @Test
    void metricsExportIsDisabledByDefault() {
        runner(Map.of("MANAGEMENT_TRACING_EXPORT_OTLP_ENABLED", "false"))
                .withBean(Clock.class, () -> Clock.SYSTEM)
                .withConfiguration(AutoConfigurations.of(OtlpMetricsExportAutoConfiguration.class))
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).doesNotHaveBean(OtlpMeterRegistry.class);
                });
    }

    @Test
    void nativeEnvironmentSwitchDisablesOtlpMetricsIndependently() {
        runner(Map.of("MANAGEMENT_TRACING_EXPORT_OTLP_ENABLED", "false",
                "MANAGEMENT_OTLP_METRICS_EXPORT_ENABLED", "false"))
                .withBean(Clock.class, () -> Clock.SYSTEM)
                .withConfiguration(AutoConfigurations.of(OtlpMetricsExportAutoConfiguration.class))
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).doesNotHaveBean(SpanExporter.class);
                    assertThat(context).doesNotHaveBean(OtlpMeterRegistry.class);
                });
    }

    @Test
    void exportsSpansToConfiguredHttpEndpoint() throws Exception {
        var received = new ArrayBlockingQueue<byte[]>(1);
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/v1/traces", exchange -> {
            received.offer(exchange.getRequestBody().readAllBytes());
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        server.start();
        try {
            String endpoint = "http://127.0.0.1:" + server.getAddress().getPort() + "/v1/traces";
            runner(Map.of("MANAGEMENT_TRACING_EXPORT_OTLP_ENABLED", "true",
                    "MANAGEMENT_OPENTELEMETRY_TRACING_EXPORT_OTLP_ENDPOINT", endpoint,
                    "TRACING_SAMPLING_PROBABILITY", "0.0")).run(context -> {
                assertThat(context).hasNotFailed();
                assertThat(context).hasSingleBean(OtlpHttpSpanExporter.class);
                assertThat(context.getBean(OtlpTracingProperties.class).getEndpoint()).isEqualTo(endpoint);
                assertThat(context.getEnvironment().getProperty("management.tracing.sampling.probability"))
                        .isEqualTo("0.0");
                var captured = new ArrayBlockingQueue<SpanData>(1);
                SpanExporter capture = new SpanExporter() {
                    public CompletableResultCode export(Collection<SpanData> spans) {
                        captured.addAll(spans);
                        return CompletableResultCode.ofSuccess();
                    }
                    public CompletableResultCode flush() { return CompletableResultCode.ofSuccess(); }
                    public CompletableResultCode shutdown() { return CompletableResultCode.ofSuccess(); }
                };
                try (var provider = SdkTracerProvider.builder()
                        .addSpanProcessor(SimpleSpanProcessor.create(capture)).build()) {
                    provider.get("test").spanBuilder("test-span").startSpan().end();
                    var span = captured.poll(10, TimeUnit.SECONDS);
                    assertThat(span).isNotNull();
                    var exporter = context.getBean(SpanExporter.class);
                    assertThat(exporter.export(java.util.List.of(span)).join(10, TimeUnit.SECONDS).isSuccess()).isTrue();
                    assertThat(received.poll(10, TimeUnit.SECONDS)).isNotEmpty();
                    server.stop(0);
                    assertThat(exporter.export(java.util.List.of(span)).join(20, TimeUnit.SECONDS).isSuccess()).isFalse();
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                    throw new AssertionError(ex);
                }
            });
        } finally {
            server.stop(0);
        }
    }
}
