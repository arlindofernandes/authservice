package com.auth.authservice.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.util.Optional;
import java.util.UUID;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.json.JsonTest;
import org.springframework.data.redis.RedisConnectionFailureException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import com.auth.authservice.exception.ProblemDetailFactory;
import com.auth.authservice.exception.ProblemDetailResponseWriter;
import com.auth.authservice.repository.UserRepository;
import com.auth.authservice.service.JwtService;
import com.auth.authservice.service.TokenBlacklistService;
import com.auth.authservice.service.ValidatedAccessToken;
import com.auth.authservice.support.TestSecurityProperties;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import io.jsonwebtoken.JwtException;
import jakarta.servlet.FilterChain;

@JsonTest
@ActiveProfiles("test")
class JwtAuthenticationFilterTest {

    @DynamicPropertySource
    static void securityProperties(DynamicPropertyRegistry registry) {
        TestSecurityProperties.register(registry);
    }

    @Autowired
    private ObjectMapper objectMapper;

    private JwtService jwtService;
    private UserDetailsService userDetailsService;
    private UserRepository userRepository;
    private TokenBlacklistService tokenBlacklistService;
    private JwtAuthenticationFilter filter;

    @BeforeEach
    void setUp() {
        jwtService = mock(JwtService.class);
        userDetailsService = mock(UserDetailsService.class);
        userRepository = mock(UserRepository.class);
        tokenBlacklistService = mock(TokenBlacklistService.class);
        filter = new JwtAuthenticationFilter(
                jwtService,
                userDetailsService,
                userRepository,
                tokenBlacklistService,
                new ProblemDetailFactory(),
                new ProblemDetailResponseWriter(objectMapper));
    }

    @AfterEach
    void clearSecurityContexts() {
        TenantContext.clear();
        SecurityContextHolder.clearContext();
    }

    @Test
    void allowsRequestsWithoutJwtToContinueToAuthorization() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/admin");
        MockHttpServletResponse response = new MockHttpServletResponse();
        FilterChain filterChain = mock(FilterChain.class);

        filter.doFilter(request, response, filterChain);

        verify(filterChain).doFilter(request, response);
        verifyNoInteractions(tokenBlacklistService, jwtService, userRepository, userDetailsService);
    }

    @Test
    void writesInvalidTokenForMalformedJwt() throws Exception {
        stubJwtFailure("invalid-token", "Malformed compact JWT");
        assertInvalidToken("invalid-token");
        verify(jwtService).validateAccessToken("invalid-token");
        verifyNoInteractions(tokenBlacklistService, userRepository);
    }

    @Test
    void writesInvalidTokenForInvalidSignature() throws Exception {
        stubJwtFailure("invalid-token", "Signature verification failed");
        assertInvalidToken("invalid-token");
    }

    @Test
    void writesInvalidTokenForExpiredJwt() throws Exception {
        stubJwtFailure("invalid-token", "JWT expired at 2026-01-01");
        assertInvalidToken("invalid-token");
    }

    @Test
    void writesInvalidTokenForRevokedJwtWithoutContinuingTheChain() throws Exception {
        stubClaims("revoked-token", "user@example.com", UUID.randomUUID(), UUID.randomUUID());
        when(tokenBlacklistService.isBlacklisted("revoked-token")).thenReturn(true);

        assertInvalidToken("revoked-token");
        verifyNoInteractions(userRepository, userDetailsService);
    }

    @Test
    void writesInvalidTokenWhenTenantIdIsMissing() throws Exception {
        stubJwtFailure("missing-tenant", "JWT tenantId claim is missing");

        assertInvalidToken("missing-tenant");
    }

    @Test
    void writesInvalidTokenWhenTenantIdIsInvalid() throws Exception {
        stubJwtFailure("invalid-tenant", "JWT tenantId claim is invalid");

        assertInvalidToken("invalid-tenant");
    }

    @Test
    void writesInvalidTokenWhenUserIdIsMissing() throws Exception {
        stubJwtFailure("missing-user", "JWT userId claim is missing");

        assertInvalidToken("missing-user");
    }

    @Test
    void writesInvalidTokenWhenUserIdIsInvalid() throws Exception {
        stubJwtFailure("invalid-user", "JWT userId claim is invalid");

        assertInvalidToken("invalid-user");
    }

    @Test
    void writesInvalidTokenWhenUserNoLongerExistsOrDoesNotMatchClaim() throws Exception {
        UUID tenantId = UUID.randomUUID();
        UUID userId = UUID.randomUUID();
        stubClaims("deleted-user", "deleted@example.com", tenantId, userId);
        when(userRepository.findByEmailAndTenantId("deleted@example.com", tenantId)).thenReturn(Optional.empty());

        assertInvalidToken("deleted-user");
        verifyNoInteractions(userDetailsService);
    }

    @Test
    void writesInvalidTokenWhenUserIdDoesNotMatchLoadedTenantUser() throws Exception {
        UUID tenantId = UUID.randomUUID();
        UUID tokenUserId = UUID.randomUUID();
        UUID currentUserId = UUID.randomUUID();
        stubClaims("recreated-user", "user@example.com", tenantId, tokenUserId);
        when(userRepository.findByEmailAndTenantId("user@example.com", tenantId))
                .thenReturn(Optional.of(user(currentUserId, "user@example.com", tenantId)));

        assertInvalidToken("recreated-user");
        verifyNoInteractions(userDetailsService);
    }

    @Test
    void writesAuthenticationServiceUnavailableWhenRedisIsDown() throws Exception {
        stubClaims("valid-token", "user@example.com", UUID.randomUUID(), UUID.randomUUID());
        when(tokenBlacklistService.isBlacklisted("valid-token"))
                .thenThrow(new RedisConnectionFailureException("Redis unavailable"));

        MockHttpServletRequest request = bearerRequest("valid-token");
        MockHttpServletResponse response = new MockHttpServletResponse();
        FilterChain filterChain = mock(FilterChain.class);

        filter.doFilter(request, response, filterChain);

        assertProblem(response, HttpStatus.SERVICE_UNAVAILABLE, "authentication-service-unavailable",
                "Authentication service is temporarily unavailable.");
        assertThat(response.getHeader(HttpHeaders.WWW_AUTHENTICATE)).isNull();
        verifyNoInteractions(userRepository, userDetailsService, filterChain);
    }

    @Test
    void failsClosedForBlacklistTimeoutAndTransientResourceFailure() throws Exception {
        stubClaims("valid-token", "user@example.com", UUID.randomUUID(), UUID.randomUUID());
        for (RuntimeException failure : java.util.List.of(
                new org.springframework.dao.QueryTimeoutException("sensitive timeout details"),
                new org.springframework.dao.TransientDataAccessResourceException("sensitive resource details"),
                new org.springframework.dao.DataAccessResourceFailureException("sensitive resource details"),
                new org.springframework.data.redis.RedisSystemException("sensitive ACL details",
                        new RuntimeException()))) {
            org.mockito.Mockito.doThrow(failure).when(tokenBlacklistService).isBlacklisted("valid-token");
            MockHttpServletRequest request = bearerRequest("valid-token");
            MockHttpServletResponse response = new MockHttpServletResponse();
            response.setHeader("X-Request-Id", "correlation-test");
            FilterChain chain = mock(FilterChain.class);

            filter.doFilter(request, response, chain);

            assertProblem(response, HttpStatus.SERVICE_UNAVAILABLE, "authentication-service-unavailable",
                    "Authentication service is temporarily unavailable.");
            assertThat(response.getHeader("X-Request-Id")).isEqualTo("correlation-test");
            assertThat(response.getContentAsString()).doesNotContain("sensitive");
            assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
            verifyNoInteractions(userRepository, userDetailsService, chain);
        }
    }

    @Test
    void doesNotClassifyProgrammingErrorsAsRedisUnavailability() throws Exception {
        stubClaims("valid-token", "user@example.com", UUID.randomUUID(), UUID.randomUUID());
        when(tokenBlacklistService.isBlacklisted("valid-token"))
                .thenThrow(new org.springframework.dao.InvalidDataAccessApiUsageException("invalid usage"));
        FilterChain chain = mock(FilterChain.class);
        assertThatThrownBy(() -> filter.doFilter(bearerRequest("valid-token"), new MockHttpServletResponse(), chain))
                .isInstanceOf(org.springframework.dao.InvalidDataAccessApiUsageException.class);
        verifyNoInteractions(userRepository, userDetailsService, chain);
    }

    @Test
    void authenticatesValidJwtForMatchingTenantUser() throws Exception {
        UUID tenantId = UUID.randomUUID();
        UUID userId = UUID.randomUUID();
        String token = "valid-token";
        String email = "user@example.com";
        UserDetails userDetails = User.withUsername(email).password("password").authorities("ROLE_USER").build();
        ValidatedAccessToken validatedToken = new ValidatedAccessToken(
                email, tenantId, userId, java.time.Instant.now().plusSeconds(60));
        when(tokenBlacklistService.isBlacklisted(token)).thenReturn(false);
        when(jwtService.validateAccessToken(token)).thenReturn(validatedToken);
        when(userRepository.findByEmailAndTenantId(email, tenantId))
                .thenReturn(Optional.of(user(userId, email, tenantId)));
        when(userDetailsService.loadUserByUsername(email)).thenReturn(userDetails);
        when(jwtService.isTokenValid(validatedToken, userDetails, tenantId))
                .thenReturn(true);

        MockHttpServletRequest request = bearerRequest(token);
        MockHttpServletResponse response = new MockHttpServletResponse();
        FilterChain filterChain = mock(FilterChain.class);

        filter.doFilter(request, response, filterChain);

        verify(filterChain).doFilter(request, response);
        verify(jwtService).validateAccessToken(token);
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNotNull();
        assertThat(TenantContext.get()).isNull();
    }

    @Test
    void clearsTenantAndSecurityContextsWhenJwtFails() throws Exception {
        stubJwtFailure("invalid-token", "Malformed JWT");
        TenantContext.set(UUID.randomUUID());
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken("existing-authentication", null));

        assertInvalidToken("invalid-token");

        assertThat(TenantContext.get()).isNull();
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    }

    @Test
    void doesNotOverwriteCommittedResponses() throws Exception {
        stubJwtFailure("invalid-token", "Malformed JWT");
        MockHttpServletRequest request = bearerRequest("invalid-token");
        MockHttpServletResponse response = new MockHttpServletResponse();
        response.setCommitted(true);
        FilterChain filterChain = mock(FilterChain.class);

        filter.doFilter(request, response, filterChain);

        assertThat(response.getContentAsByteArray()).isEmpty();
        assertThat(response.getHeader(HttpHeaders.WWW_AUTHENTICATE)).isNull();
        verifyNoInteractions(filterChain);
    }

    private void assertInvalidToken(String token) throws Exception {
        MockHttpServletRequest request = bearerRequest(token);
        MockHttpServletResponse response = new MockHttpServletResponse();
        FilterChain filterChain = mock(FilterChain.class);

        filter.doFilter(request, response, filterChain);

        assertProblem(response, HttpStatus.UNAUTHORIZED, "invalid-token", "The access token is invalid.");
        assertThat(response.getHeader(HttpHeaders.WWW_AUTHENTICATE)).isEqualTo("Bearer");
        assertThat(response.getContentAsString()).doesNotContain("Malformed", "Signature", "expired");
        verifyNoInteractions(filterChain);
    }

    private void assertProblem(
            MockHttpServletResponse response,
            HttpStatus status,
            String code,
            String detail) throws Exception {
        JsonNode body = objectMapper.readTree(response.getContentAsByteArray());
        assertThat(response.getStatus()).isEqualTo(status.value());
        assertThat(MediaType.APPLICATION_PROBLEM_JSON.isCompatibleWith(
                MediaType.parseMediaType(response.getContentType()))).isTrue();
        assertThat(body.path("type").asText()).isEqualTo("/problems/" + code);
        assertThat(body.path("title").asText()).isNotBlank();
        assertThat(body.path("status").asInt()).isEqualTo(status.value());
        assertThat(body.path("detail").asText()).isEqualTo(detail);
        assertThat(body.path("instance").asText()).isEqualTo("/api/admin");
        assertThat(body.path("code").asText()).isEqualTo(code);
    }

    private void stubJwtFailure(String token, String message) {
        when(jwtService.validateAccessToken(token)).thenThrow(new JwtException(message));
    }

    private void stubClaims(String token, String email, UUID tenantId, UUID userId) {
        when(tokenBlacklistService.isBlacklisted(token)).thenReturn(false);
        when(jwtService.validateAccessToken(token)).thenReturn(
                new ValidatedAccessToken(email, tenantId, userId, java.time.Instant.now().plusSeconds(60)));
    }

    private MockHttpServletRequest bearerRequest(String token) {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/admin");
        request.addHeader(HttpHeaders.AUTHORIZATION, "Bearer " + token);
        return request;
    }

    private com.auth.authservice.entity.User user(UUID id, String email, UUID tenantId) {
        com.auth.authservice.entity.User user = new com.auth.authservice.entity.User();
        user.setId(id);
        user.setEmail(email);
        user.setTenantId(tenantId);
        return user;
    }
}
