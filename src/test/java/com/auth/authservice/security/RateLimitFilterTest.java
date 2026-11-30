package com.auth.authservice.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.time.Duration;
import java.util.stream.Stream;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.json.JsonTest;
import org.springframework.data.redis.RedisConnectionFailureException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import com.auth.authservice.exception.ProblemDetailFactory;
import com.auth.authservice.exception.ProblemDetailResponseWriter;
import com.auth.authservice.support.TestSecurityProperties;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;

import jakarta.servlet.FilterChain;

@JsonTest
@ActiveProfiles("test")
class RateLimitFilterTest {

    @DynamicPropertySource
    static void securityProperties(DynamicPropertyRegistry registry) {
        TestSecurityProperties.register(registry);
    }
    private static final String CLIENT_IP = "203.0.113.10";

    @Autowired
    private ObjectMapper objectMapper;

    private RateLimitService rateLimitService;
    private RateLimitFilter filter;

    @BeforeEach
    void setUp() {
        rateLimitService = mock(RateLimitService.class);
        filter = new RateLimitFilter(
                rateLimitService,
                new ProblemDetailFactory(),
                new ProblemDetailResponseWriter(objectMapper),
                new SimpleMeterRegistry());
    }

    @ParameterizedTest
    @MethodSource("limitedEndpoints")
    void allowsRequestsWithinTheApprovedLimit(
            String path, String bucket, int maxRequests, Duration window) throws Exception {
        when(rateLimitService.isAllowed(bucket, CLIENT_IP, maxRequests, window)).thenReturn(true);
        MockHttpServletRequest request = request(path);
        MockHttpServletResponse response = new MockHttpServletResponse();
        FilterChain filterChain = mock(FilterChain.class);

        filter.doFilter(request, response, filterChain);

        verify(rateLimitService).isAllowed(bucket, CLIENT_IP, maxRequests, window);
        verify(filterChain).doFilter(request, response);
    }

    @ParameterizedTest
    @MethodSource("limitedEndpoints")
    void returnsProblemDetailAndRetryAfterWhenLimitIsExceeded(
            String path, String bucket, int maxRequests, Duration window) throws Exception {
        when(rateLimitService.isAllowed(bucket, CLIENT_IP, maxRequests, window)).thenReturn(false);
        MockHttpServletRequest request = request(path);
        MockHttpServletResponse response = new MockHttpServletResponse();
        response.setHeader("X-Request-Id", "request-123");
        FilterChain filterChain = mock(FilterChain.class);

        filter.doFilter(request, response, filterChain);

        assertProblem(response, HttpStatus.TOO_MANY_REQUESTS, "rate-limit-exceeded",
                "Too many requests. Try again later.", path);
        assertThat(response.getHeader(HttpHeaders.RETRY_AFTER)).isEqualTo(Long.toString(window.toSeconds()));
        assertThat(response.getHeader("X-Request-Id")).isEqualTo("request-123");
        assertThat(response.getContentAsString()).doesNotContain("rate-limit:", CLIENT_IP, "Redis");
        verifyNoInteractions(filterChain);
    }

    @ParameterizedTest
    @MethodSource("limitedEndpoints")
    void returnsProblemDetailWhenRedisIsDown(
            String path, String bucket, int maxRequests, Duration window) throws Exception {
        when(rateLimitService.isAllowed(bucket, CLIENT_IP, maxRequests, window))
                .thenThrow(new RedisConnectionFailureException("redis.internal is unavailable"));
        MockHttpServletRequest request = request(path);
        MockHttpServletResponse response = new MockHttpServletResponse();
        FilterChain filterChain = mock(FilterChain.class);

        filter.doFilter(request, response, filterChain);

        assertProblem(response, HttpStatus.SERVICE_UNAVAILABLE, "rate-limit-service-unavailable",
                "Rate limiting service is temporarily unavailable.", path);
        assertThat(response.getHeader(HttpHeaders.RETRY_AFTER)).isNull();
        assertThat(response.getContentAsString()).doesNotContain("redis.internal", "Redis");
        verifyNoInteractions(filterChain);
    }

    @ParameterizedTest
    @MethodSource("limitedEndpoints")
    void doesNotOverwriteCommittedResponses(
            String path, String bucket, int maxRequests, Duration window) throws Exception {
        when(rateLimitService.isAllowed(bucket, CLIENT_IP, maxRequests, window)).thenReturn(false);
        MockHttpServletResponse response = new MockHttpServletResponse();
        response.setHeader("X-Existing", "preserved");
        response.setCommitted(true);
        FilterChain filterChain = mock(FilterChain.class);

        filter.doFilter(request(path), response, filterChain);

        assertThat(response.getContentAsByteArray()).isEmpty();
        assertThat(response.getHeader(HttpHeaders.RETRY_AFTER)).isNull();
        assertThat(response.getHeader("X-Existing")).isEqualTo("preserved");
        verifyNoInteractions(filterChain);
    }

    @ParameterizedTest
    @MethodSource("spoofedForwardingHeaders")
    void ignoresClientSuppliedForwardingHeadersWhenTheContainerHasNotTrustedThem(String header, String value)
            throws Exception {
        MockHttpServletRequest request = request("/auth/login");
        request.addHeader(header, value);
        MockHttpServletResponse response = new MockHttpServletResponse();
        FilterChain filterChain = mock(FilterChain.class);
        when(rateLimitService.isAllowed("login", CLIENT_IP, 5, Duration.ofMinutes(1))).thenReturn(true);

        filter.doFilter(request, response, filterChain);

        verify(rateLimitService).isAllowed("login", CLIENT_IP, 5, Duration.ofMinutes(1));
        verify(filterChain).doFilter(request, response);
    }

    private void assertProblem(
            MockHttpServletResponse response,
            HttpStatus status,
            String code,
            String detail,
            String instance) throws Exception {
        JsonNode body = objectMapper.readTree(response.getContentAsByteArray());
        assertThat(response.getStatus()).isEqualTo(status.value());
        assertThat(MediaType.APPLICATION_PROBLEM_JSON.isCompatibleWith(
                MediaType.parseMediaType(response.getContentType()))).isTrue();
        assertThat(body.path("type").asText()).isEqualTo("/problems/" + code);
        assertThat(body.path("title").asText()).isNotBlank();
        assertThat(body.path("status").asInt()).isEqualTo(status.value());
        assertThat(body.path("detail").asText()).isEqualTo(detail);
        assertThat(body.path("instance").asText()).isEqualTo(instance);
        assertThat(body.path("code").asText()).isEqualTo(code);
    }

    private MockHttpServletRequest request(String path) {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", path);
        request.setRemoteAddr(CLIENT_IP);
        return request;
    }

    private static Stream<Arguments> limitedEndpoints() {
        return Stream.of(
                Arguments.of("/auth/login", "login", 5, Duration.ofMinutes(1)),
                Arguments.of("/auth/refresh", "refresh", 10, Duration.ofMinutes(1)),
                Arguments.of("/admin/tenants", "tenant-creation", 3, Duration.ofHours(1)),
                Arguments.of("/auth/membership-requests", "membership-request", 3, Duration.ofHours(1)));
    }

    private static Stream<Arguments> spoofedForwardingHeaders() {
        return Stream.of(
                Arguments.of("X-Forwarded-For", "198.51.100.9"),
                Arguments.of("Forwarded", "for=198.51.100.9"),
                Arguments.of("X-Real-IP", "198.51.100.9"),
                Arguments.of("X-Forwarded-For", "not-an-ip"),
                Arguments.of("X-Forwarded-For", "[2001:db8::1]"));
    }
}
