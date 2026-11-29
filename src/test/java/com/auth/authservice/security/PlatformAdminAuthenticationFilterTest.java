package com.auth.authservice.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

import java.util.List;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.json.JsonTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import com.auth.authservice.config.AdminRegistrationProperties;
import com.auth.authservice.exception.ProblemDetailFactory;
import com.auth.authservice.exception.ProblemDetailResponseWriter;
import com.auth.authservice.support.TestSecurityProperties;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import jakarta.servlet.FilterChain;

@JsonTest
@ActiveProfiles("test")
class PlatformAdminAuthenticationFilterTest {

    @DynamicPropertySource
    static void securityProperties(DynamicPropertyRegistry registry) {
        TestSecurityProperties.register(registry);
    }
    private static final String ADMIN_TOKEN = "platform-admin-test-token";

    @Autowired
    private ObjectMapper objectMapper;

    private PlatformAdminAuthenticationFilter filter;

    @BeforeEach
    void setUp() {
        AdminRegistrationProperties properties = new AdminRegistrationProperties();
        properties.setToken(ADMIN_TOKEN);
        filter = new PlatformAdminAuthenticationFilter(
                properties,
                new ProblemDetailFactory(),
                new ProblemDetailResponseWriter(objectMapper));
    }

    @AfterEach
    void clearSecurityContext() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void authenticatesValidPlatformCredentialForTenantCreation() throws Exception {
        MockHttpServletRequest request = protectedRequest("POST", "/admin/tenants");
        request.addHeader(PlatformAdminAuthenticationFilter.ADMIN_TOKEN_HEADER, ADMIN_TOKEN);
        MockHttpServletResponse response = new MockHttpServletResponse();
        FilterChain filterChain = mock(FilterChain.class);

        filter.doFilter(request, response, filterChain);

        verify(filterChain).doFilter(request, response);
        assertThat(SecurityContextHolder.getContext().getAuthentication().getName()).isEqualTo("platform-admin");
        assertThat(SecurityContextHolder.getContext().getAuthentication().getAuthorities())
                .extracting("authority").containsExactly("ROLE_PLATFORM_ADMIN");
    }

    @Test
    void authenticatesValidPlatformCredentialForPrometheus() throws Exception {
        MockHttpServletRequest request = protectedRequest("GET", "/actuator/prometheus");
        request.addHeader(PlatformAdminAuthenticationFilter.ADMIN_TOKEN_HEADER, ADMIN_TOKEN);
        MockHttpServletResponse response = new MockHttpServletResponse();
        FilterChain filterChain = mock(FilterChain.class);

        filter.doFilter(request, response, filterChain);

        verify(filterChain).doFilter(request, response);
        assertThat(SecurityContextHolder.getContext().getAuthentication().getAuthorities())
                .extracting("authority").containsExactly("ROLE_PLATFORM_ADMIN");
    }

    @Test
    void returnsTheSameSafeProblemForMissingAndIncorrectCredentials() throws Exception {
        MockHttpServletResponse missingResponse = reject(protectedRequest("POST", "/admin/tenants"));
        MockHttpServletRequest incorrectRequest = protectedRequest("POST", "/admin/tenants");
        incorrectRequest.addHeader(PlatformAdminAuthenticationFilter.ADMIN_TOKEN_HEADER, "incorrect-token");
        MockHttpServletResponse incorrectResponse = reject(incorrectRequest);

        assertProblem(missingResponse, "/admin/tenants");
        assertProblem(incorrectResponse, "/admin/tenants");
        assertThat(missingResponse.getContentAsString()).isEqualTo(incorrectResponse.getContentAsString());
    }

    @Test
    void preservesExistingHeadersWhenRejectingCredential() throws Exception {
        MockHttpServletRequest request = protectedRequest("POST", "/admin/tenants");
        MockHttpServletResponse response = new MockHttpServletResponse();
        response.setHeader("X-Request-Id", "request-123");
        response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "ExistingScheme");
        FilterChain filterChain = mock(FilterChain.class);

        filter.doFilter(request, response, filterChain);

        assertProblem(response, "/admin/tenants", "ExistingScheme");
        assertThat(response.getHeader("X-Request-Id")).isEqualTo("request-123");
        assertThat(response.getHeader(HttpHeaders.WWW_AUTHENTICATE)).isEqualTo("ExistingScheme");
        verifyNoInteractions(filterChain);
    }

    @Test
    void doesNotOverwriteCommittedResponses() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        response.setHeader("X-Existing", "preserved");
        response.setCommitted(true);
        FilterChain filterChain = mock(FilterChain.class);

        filter.doFilter(protectedRequest("POST", "/admin/tenants"), response, filterChain);

        assertThat(response.getContentAsByteArray()).isEmpty();
        assertThat(response.getHeader("X-Existing")).isEqualTo("preserved");
        assertThat(response.getHeader(HttpHeaders.WWW_AUTHENTICATE)).isNull();
        verifyNoInteractions(filterChain);
    }

    @Test
    void leavesEndpointsOutsideItsScopeUntouched() throws Exception {
        MockHttpServletRequest request = protectedRequest("GET", "/api/admin");
        MockHttpServletResponse response = new MockHttpServletResponse();
        FilterChain filterChain = mock(FilterChain.class);

        filter.doFilter(request, response, filterChain);

        verify(filterChain).doFilter(request, response);
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    }

    @Test
    void doesNotTreatTenantAdminRoleAsPlatformCredential() throws Exception {
        SecurityContextHolder.getContext().setAuthentication(new UsernamePasswordAuthenticationToken(
                "tenant-admin", null, List.of(new SimpleGrantedAuthority("ROLE_ADMIN"))));
        MockHttpServletResponse response = reject(protectedRequest("POST", "/admin/tenants"));

        assertProblem(response, "/admin/tenants");
        assertThat(SecurityContextHolder.getContext().getAuthentication().getAuthorities())
                .extracting("authority").containsExactly("ROLE_ADMIN");
    }

    private MockHttpServletResponse reject(MockHttpServletRequest request) throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        FilterChain filterChain = mock(FilterChain.class);
        filter.doFilter(request, response, filterChain);
        verifyNoInteractions(filterChain);
        return response;
    }

    private void assertProblem(MockHttpServletResponse response, String instance) throws Exception {
        assertProblem(response, instance, "AdminToken");
    }

    private void assertProblem(
            MockHttpServletResponse response,
            String instance,
            String expectedWwwAuthenticate) throws Exception {
        JsonNode body = objectMapper.readTree(response.getContentAsByteArray());
        assertThat(response.getStatus()).isEqualTo(HttpStatus.UNAUTHORIZED.value());
        assertThat(MediaType.APPLICATION_PROBLEM_JSON.isCompatibleWith(
                MediaType.parseMediaType(response.getContentType()))).isTrue();
        assertThat(response.getHeader(HttpHeaders.WWW_AUTHENTICATE)).isEqualTo(expectedWwwAuthenticate);
        assertThat(body.path("type").asText()).isEqualTo("/problems/invalid-platform-admin-token");
        assertThat(body.path("title").asText()).isEqualTo("Invalid platform administrator token");
        assertThat(body.path("status").asInt()).isEqualTo(401);
        assertThat(body.path("detail").asText()).isEqualTo("Platform administrator authentication is required.");
        assertThat(body.path("instance").asText()).isEqualTo(instance);
        assertThat(body.path("code").asText()).isEqualTo("invalid-platform-admin-token");
        assertThat(response.getContentAsString()).doesNotContain(ADMIN_TOKEN, "incorrect-token");
    }

    private MockHttpServletRequest protectedRequest(String method, String path) {
        return new MockHttpServletRequest(method, path);
    }
}
