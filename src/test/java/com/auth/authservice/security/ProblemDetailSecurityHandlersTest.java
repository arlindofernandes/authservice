package com.auth.authservice.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.json.JsonTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import com.auth.authservice.exception.ProblemDetailFactory;
import com.auth.authservice.exception.ProblemDetailResponseWriter;
import com.auth.authservice.support.TestSecurityProperties;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

@JsonTest
@ActiveProfiles("test")
class ProblemDetailSecurityHandlersTest {

    @DynamicPropertySource
    static void securityProperties(DynamicPropertyRegistry registry) {
        TestSecurityProperties.register(registry);
    }

    @Autowired
    private ObjectMapper objectMapper;

    private final ProblemDetailFactory problemDetailFactory = new ProblemDetailFactory();

    @Test
    void authenticationEntryPointWritesSafeRfc9457ResponseAndBearerChallenge() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/admin");
        MockHttpServletResponse response = new MockHttpServletResponse();
        response.setHeader("X-Request-Id", "request-123");

        authenticationEntryPoint().commence(request, response,
                new BadCredentialsException("JWT signature validation failed: secret-token"));

        JsonNode body = objectMapper.readTree(response.getContentAsByteArray());
        assertThat(response.getStatus()).isEqualTo(HttpStatus.UNAUTHORIZED.value());
        assertThat(MediaType.APPLICATION_PROBLEM_JSON.isCompatibleWith(
                MediaType.parseMediaType(response.getContentType()))).isTrue();
        assertThat(response.getHeader(HttpHeaders.WWW_AUTHENTICATE)).isEqualTo("Bearer");
        assertThat(response.getHeader("X-Request-Id")).isEqualTo("request-123");
        assertProblem(body, "unauthorized", "Unauthorized", 401, "Authentication is required.", "/api/admin");
        assertThat(response.getContentAsString()).doesNotContain("secret-token", "signature validation");
    }

    @Test
    void authenticationEntryPointPreservesExistingChallengeAndCommittedResponses() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/admin");
        MockHttpServletResponse response = new MockHttpServletResponse();
        response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "Custom");

        authenticationEntryPoint().commence(request, response, new BadCredentialsException("internal"));

        assertThat(response.getHeader(HttpHeaders.WWW_AUTHENTICATE)).isEqualTo("Custom");

        MockHttpServletResponse committedResponse = new MockHttpServletResponse();
        committedResponse.setCommitted(true);
        authenticationEntryPoint().commence(request, committedResponse, new BadCredentialsException("internal"));

        assertThat(committedResponse.getContentAsByteArray()).isEmpty();
        assertThat(committedResponse.getHeader(HttpHeaders.WWW_AUTHENTICATE)).isNull();
    }

    @Test
    void accessDeniedHandlerWritesSafeRfc9457ResponseAndPreservesHeaders() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/tenants/membership-requests");
        MockHttpServletResponse response = new MockHttpServletResponse();
        response.setHeader("X-Request-Id", "request-456");

        accessDeniedHandler().handle(request, response,
                new AccessDeniedException("Missing ADMIN permission for tenant acme"));

        JsonNode body = objectMapper.readTree(response.getContentAsByteArray());
        assertThat(response.getStatus()).isEqualTo(HttpStatus.FORBIDDEN.value());
        assertThat(MediaType.APPLICATION_PROBLEM_JSON.isCompatibleWith(
                MediaType.parseMediaType(response.getContentType()))).isTrue();
        assertThat(response.getHeader("X-Request-Id")).isEqualTo("request-456");
        assertProblem(body, "access-denied", "Access denied", 403,
                "You do not have permission to perform this action.", "/tenants/membership-requests");
        assertThat(response.getContentAsString()).doesNotContain("ADMIN", "acme");
    }

    @Test
    void accessDeniedHandlerDoesNotOverwriteCommittedResponse() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/admin");
        MockHttpServletResponse response = new MockHttpServletResponse();
        response.setCommitted(true);

        accessDeniedHandler().handle(request, response, new AccessDeniedException("internal"));

        assertThat(response.getContentAsByteArray()).isEmpty();
    }

    private ProblemDetailAuthenticationEntryPoint authenticationEntryPoint() {
        return new ProblemDetailAuthenticationEntryPoint(problemDetailFactory, new ProblemDetailResponseWriter(objectMapper));
    }

    private ProblemDetailAccessDeniedHandler accessDeniedHandler() {
        return new ProblemDetailAccessDeniedHandler(problemDetailFactory, new ProblemDetailResponseWriter(objectMapper));
    }

    private void assertProblem(
            JsonNode body,
            String code,
            String title,
            int status,
            String detail,
            String instance) {
        assertThat(body.path("type").asText()).isEqualTo(URI.create("/problems/" + code).toString());
        assertThat(body.path("title").asText()).isEqualTo(title);
        assertThat(body.path("status").asInt()).isEqualTo(status);
        assertThat(body.path("detail").asText()).isEqualTo(detail);
        assertThat(body.path("instance").asText()).isEqualTo(instance);
        assertThat(body.path("code").asText()).isEqualTo(code);
    }
}
