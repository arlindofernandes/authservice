package com.auth.authservice.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.Set;
import java.util.UUID;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.userdetails.User;

import com.auth.authservice.config.JwtProperties;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;

class JwtServiceTest {
    private JwtService jwtService;
    private KeyPair keyPair;

    @BeforeEach
    void setUp() throws Exception {
        keyPair = KeyPairGenerator.getInstance("RSA").generateKeyPair();
        JwtProperties properties = new JwtProperties();
        properties.setPrivateKey(Base64.getEncoder().encodeToString(keyPair.getPrivate().getEncoded()));
        properties.setPublicKey(Base64.getEncoder().encodeToString(keyPair.getPublic().getEncoded()));
        properties.setIssuer("auth-service-test");
        properties.setAudience("test-clients");
        properties.setKeyId("test-key-1");
        properties.setExpiration(3600000);
        jwtService = new JwtService(properties);
    }

    @Test
    void shouldExposeTenantIdFromValidatedToken() {
        UUID tenantId = UUID.randomUUID();
        assertThat(jwtService.validateAccessToken(token("user@example.com", tenantId.toString(), true, true)).tenantId())
                .isEqualTo(tenantId);
    }

    @Test
    void shouldIncludeUserIdInGeneratedToken() {
        UUID userId = UUID.randomUUID();
        UUID tenantId = UUID.randomUUID();
        com.auth.authservice.entity.User user = new com.auth.authservice.entity.User();
        user.setId(userId);
        user.setEmail("user@example.com");
        user.setTenantId(tenantId);
        user.setRoles(Set.of());

        String generatedToken = jwtService.generateToken(user);

        assertThat(jwtService.validateAccessToken(generatedToken).userId()).isEqualTo(userId);
    }

    @Test
    void shouldThrowExceptionWhenTenantIdIsMissing() {
        assertThatThrownBy(() -> jwtService.validateAccessToken(token("user@example.com", null, true, true)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("JWT tenantId claim is missing");
    }

    @Test
    void shouldThrowExceptionWhenTenantIdIsInvalid() {
        assertThatThrownBy(() -> jwtService.validateAccessToken(token("user@example.com", "invalid-uuid", true, true)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("JWT tenantId claim is invalid");
    }

    @Test
    void shouldRejectTokenWithoutExpiration() {
        UUID tenantId = UUID.randomUUID();
        assertThatThrownBy(() -> jwtService.validateAccessToken(token("user@example.com", tenantId.toString(), false, true)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("JWT expiration claim is missing");
    }

    @Test
    void shouldRejectTokenWithoutSubject() {
        UUID tenantId = UUID.randomUUID();
        assertThatThrownBy(() -> jwtService.validateAccessToken(token(null, tenantId.toString(), true, true)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("JWT subject claim is missing");
    }

    @Test
    void shouldRejectTokenWhenTenantIdDoesNotMatch() {
        assertThat(jwtService.isTokenValid(
                jwtService.validateAccessToken(token("user@example.com", UUID.randomUUID().toString(), true, true)), user(), UUID.randomUUID()))
                .isFalse();
    }

    @Test
    void shouldRejectTokenForDisabledUser() {
        UUID tenantId = UUID.randomUUID();
        var disabledUser = User.withUsername("user@example.com").password("password").authorities("ROLE_USER").disabled(true).build();
        assertThat(jwtService.isTokenValid(
                jwtService.validateAccessToken(token("user@example.com", tenantId.toString(), true, true)), disabledUser, tenantId)).isFalse();
    }

    @Test
    void shouldValidateRs256TokenAndReturnTrustedIdentityClaims() {
        UUID tenantId = UUID.randomUUID();
        UUID userId = UUID.randomUUID();
        String accessToken = token("user@example.com", tenantId.toString(), true, true, userId);

        ValidatedAccessToken validated = jwtService.validateAccessToken(accessToken);

        assertThat(validated.email()).isEqualTo("user@example.com");
        assertThat(validated.tenantId()).isEqualTo(tenantId);
        assertThat(validated.userId()).isEqualTo(userId);
        assertThat(validated.expiresAt()).isAfter(Instant.now());
    }

    @Test
    void shouldRejectTokenSignedWithAnotherRsaAlgorithm() {
        UUID tenantId = UUID.randomUUID();
        UUID userId = UUID.randomUUID();
        String rs512Token = Jwts.builder()
                .setIssuer("auth-service-test")
                .setAudience("test-clients")
                .setSubject("user@example.com")
                .setId(UUID.randomUUID().toString())
                .claim("tenantId", tenantId.toString())
                .claim("userId", userId.toString())
                .setExpiration(new Date(System.currentTimeMillis() + 3600000))
                .signWith(keyPair.getPrivate(), SignatureAlgorithm.RS512)
                .compact();

        assertThatThrownBy(() -> jwtService.validateAccessToken(rs512Token))
                .isInstanceOf(io.jsonwebtoken.UnsupportedJwtException.class);
    }

    @Test
    void shouldRejectTokenWithAnInvalidSignature() throws Exception {
        KeyPair anotherKeyPair = KeyPairGenerator.getInstance("RSA").generateKeyPair();
        UUID tenantId = UUID.randomUUID();
        String tokenSignedByAnotherKey = Jwts.builder().setIssuer("auth-service-test").setAudience("test-clients")
                .setSubject("user@example.com").setId(UUID.randomUUID().toString())
                .claim("tenantId", tenantId.toString()).claim("userId", UUID.randomUUID().toString())
                .setExpiration(new Date(System.currentTimeMillis() + 3600000))
                .signWith(anotherKeyPair.getPrivate(), SignatureAlgorithm.RS256).compact();

        assertThatThrownBy(() -> jwtService.validateAccessToken(tokenSignedByAnotherKey))
                .isInstanceOf(io.jsonwebtoken.JwtException.class);
    }

    @Test
    void shouldRejectUnsignedExpiredAndInvalidIssuerOrAudienceTokens() {
        UUID tenantId = UUID.randomUUID();
        UUID userId = UUID.randomUUID();
        String unsigned = Jwts.builder().setSubject("user@example.com").compact();
        String expired = Jwts.builder().setIssuer("auth-service-test").setAudience("test-clients")
                .setSubject("user@example.com").setId(UUID.randomUUID().toString())
                .claim("tenantId", tenantId.toString()).claim("userId", userId.toString())
                .setExpiration(new Date(System.currentTimeMillis() - 1000))
                .signWith(keyPair.getPrivate(), SignatureAlgorithm.RS256).compact();
        String wrongIssuer = signedToken("another-issuer", "test-clients", tenantId, userId);
        String wrongAudience = signedToken("auth-service-test", "another-audience", tenantId, userId);

        assertThatThrownBy(() -> jwtService.validateAccessToken(unsigned)).isInstanceOf(io.jsonwebtoken.JwtException.class);
        assertThatThrownBy(() -> jwtService.validateAccessToken(expired)).isInstanceOf(io.jsonwebtoken.ExpiredJwtException.class);
        assertThatThrownBy(() -> jwtService.validateAccessToken(wrongIssuer)).isInstanceOf(io.jsonwebtoken.JwtException.class);
        assertThatThrownBy(() -> jwtService.validateAccessToken(wrongAudience)).isInstanceOf(io.jsonwebtoken.JwtException.class);
    }

    @Test
    void shouldRejectTokensWithoutIssuerOrAudience() {
        UUID tenantId = UUID.randomUUID();
        UUID userId = UUID.randomUUID();
        String missingIssuer = signedToken(null, "test-clients", tenantId, userId);
        String missingAudience = signedToken("auth-service-test", null, tenantId, userId);

        assertThatThrownBy(() -> jwtService.validateAccessToken(missingIssuer)).isInstanceOf(io.jsonwebtoken.JwtException.class);
        assertThatThrownBy(() -> jwtService.validateAccessToken(missingAudience)).isInstanceOf(io.jsonwebtoken.JwtException.class);
    }

    @Test
    void shouldRejectTokensWithMissingOrInvalidUserId() {
        UUID tenantId = UUID.randomUUID();
        String missingUserId = token("user@example.com", tenantId.toString(), true, true, null);
        String invalidUserId = Jwts.builder().setIssuer("auth-service-test").setAudience("test-clients")
                .setSubject("user@example.com").setId(UUID.randomUUID().toString())
                .claim("tenantId", tenantId.toString()).claim("userId", "not-a-uuid")
                .setExpiration(new Date(System.currentTimeMillis() + 3600000))
                .signWith(keyPair.getPrivate(), SignatureAlgorithm.RS256).compact();

        assertThatThrownBy(() -> jwtService.validateAccessToken(missingUserId))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("JWT userId claim is missing");
        assertThatThrownBy(() -> jwtService.validateAccessToken(invalidUserId))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("JWT userId claim is invalid");
    }

    private String token(String subject, String tenantId, boolean withExpiration, boolean withId) {
        return token(subject, tenantId, withExpiration, withId, UUID.randomUUID());
    }

    private String token(String subject, String tenantId, boolean withExpiration, boolean withId, UUID userId) {
        var builder = Jwts.builder()
                .setHeaderParam("kid", "test-key-1")
                .setIssuer("auth-service-test")
                .setAudience("test-clients")
                .setIssuedAt(new Date());
        if (subject != null) builder.setSubject(subject);
        if (tenantId != null) builder.claim("tenantId", tenantId);
        if (userId != null) builder.claim("userId", userId.toString());
        if (withId) builder.setId(UUID.randomUUID().toString());
        if (withExpiration) builder.setExpiration(new Date(System.currentTimeMillis() + 3600000));
        return builder.signWith(keyPair.getPrivate(), SignatureAlgorithm.RS256).compact();
    }

    private String signedToken(String issuer, String audience, UUID tenantId, UUID userId) {
        return Jwts.builder().setIssuer(issuer).setAudience(audience).setSubject("user@example.com")
                .setId(UUID.randomUUID().toString()).claim("tenantId", tenantId.toString())
                .claim("userId", userId.toString()).setExpiration(new Date(System.currentTimeMillis() + 3600000))
                .signWith(keyPair.getPrivate(), SignatureAlgorithm.RS256).compact();
    }

    private org.springframework.security.core.userdetails.UserDetails user() {
        return User.withUsername("user@example.com").password("password").authorities("ROLE_USER").build();
    }
}
