package com.auth.authservice.service;

import java.math.BigInteger;
import java.security.PrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import com.auth.authservice.config.JwtProperties;
import com.auth.authservice.entity.User;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.UnsupportedJwtException;

@Service
public class JwtService {
    private final JwtProperties jwtProperties;

    public JwtService(JwtProperties jwtProperties) {
        this.jwtProperties = jwtProperties;
    }

    public String generateToken(User user) {
        var rolesList = user.getRoles();
        List<String> roles = rolesList.stream().map(role -> role.getName()).toList();
        List<String> permissions = rolesList.stream()
                .flatMap(role -> role.getPermissions().stream())
                .map(permission -> permission.getName())
                .distinct()
                .toList();

        return Jwts.builder()
                .setHeaderParam("kid", jwtProperties.getKeyId())
                .setIssuer(jwtProperties.getIssuer())
                .setAudience(jwtProperties.getAudience())
                .setSubject(user.getEmail())
                .setId(UUID.randomUUID().toString())
                .claim("tenantId", user.getTenantId().toString())
                .claim("userId", user.getId().toString())
                .claim("roles", roles)
                .claim("permissions", permissions)
                .setIssuedAt(new Date())
                .setExpiration(new Date(System.currentTimeMillis() + jwtProperties.getExpiration()))
                .signWith(signingKey(), SignatureAlgorithm.RS256)
                .compact();
    }

    /**
     * Validates a compact access token once and returns only the identity claims needed by callers.
     * No value in the returned record originates from an unverified JWT.
     */
    public ValidatedAccessToken validateAccessToken(String token) {
        Jws<Claims> parsed = Jwts.parserBuilder()
                .requireIssuer(jwtProperties.getIssuer())
                .requireAudience(jwtProperties.getAudience())
                .setSigningKey(jwtProperties.getPublicKey())
                .build()
                .parseClaimsJws(token);

        if (!SignatureAlgorithm.RS256.getValue().equals(parsed.getHeader().getAlgorithm())) {
            throw new UnsupportedJwtException("JWT signing algorithm is not allowed");
        }

        Claims claims = parsed.getBody();
        String email = claims.getSubject();
        if (email == null || email.isBlank()) {
            throw new IllegalArgumentException("JWT subject claim is missing");
        }
        if (claims.getId() == null || claims.getId().isBlank()) {
            throw new IllegalArgumentException("JWT id claim is missing");
        }
        if (claims.getExpiration() == null) {
            throw new IllegalArgumentException("JWT expiration claim is missing");
        }

        return new ValidatedAccessToken(email, requiredUuidClaim(claims, "tenantId"),
                requiredUuidClaim(claims, "userId"), claims.getExpiration().toInstant());
    }

    public String extractEmail(String token) { return validateAccessToken(token).email(); }
    public long getExpiration() { return jwtProperties.getExpiration(); }

    public boolean isTokenValid(String token, UserDetails userDetails, UUID expectedTenantId) {
        return isTokenValid(validateAccessToken(token), userDetails, expectedTenantId);
    }

    public boolean isTokenValid(ValidatedAccessToken token, UserDetails userDetails, UUID expectedTenantId) {
        if (userDetails == null || expectedTenantId == null) return false;
        return token.email().equals(userDetails.getUsername())
                && token.tenantId().equals(expectedTenantId)
                && userDetails.isEnabled()
                && userDetails.isAccountNonExpired()
                && userDetails.isAccountNonLocked()
                && userDetails.isCredentialsNonExpired();
    }

    public Map<String, Object> getJwkSet() {
        RSAPublicKey publicKey = (RSAPublicKey) jwtProperties.getPublicKey();
        return Map.of("keys", List.of(Map.of(
                "kty", "RSA", "use", "sig", "alg", "RS256", "kid", jwtProperties.getKeyId(),
                "n", base64Url(publicKey.getModulus()), "e", base64Url(publicKey.getPublicExponent()))));
    }

    private PrivateKey signingKey() { return jwtProperties.getPrivateKey(); }

    public long getRemainingTime(String token) {
        return validateAccessToken(token).expiresAt().toEpochMilli() - System.currentTimeMillis();
    }

    public UUID extractTenantId(String token) {
        return validateAccessToken(token).tenantId();
    }

    public UUID extractUserId(String token) {
        return validateAccessToken(token).userId();
    }

    private UUID requiredUuidClaim(Claims claims, String claimName) {
        String value = claims.get(claimName, String.class);
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("JWT " + claimName + " claim is missing");
        }
        try {
            return UUID.fromString(value);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("JWT " + claimName + " claim is invalid", e);
        }
    }

    private String base64Url(BigInteger value) {
        byte[] bytes = value.toByteArray();
        int start = bytes.length > 1 && bytes[0] == 0 ? 1 : 0;
        return Base64.getUrlEncoder().withoutPadding().encodeToString(Arrays.copyOfRange(bytes, start, bytes.length));
    }
}
