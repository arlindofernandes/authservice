package com.auth.authservice.service;

import java.time.Instant;
import java.util.UUID;

/**
 * Identity claims extracted from an access token only after its signature and registered claims
 * have been validated by {@link JwtService}.
 */
public record ValidatedAccessToken(String email, UUID tenantId, UUID userId, Instant expiresAt) {
}
