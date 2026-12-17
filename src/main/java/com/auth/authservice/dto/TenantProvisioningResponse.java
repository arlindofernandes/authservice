package com.auth.authservice.dto;

import io.swagger.v3.oas.annotations.media.Schema;

public class TenantProvisioningResponse {

    @Schema(requiredMode = Schema.RequiredMode.REQUIRED, description = "Signed access token", example = "synthetic-access-token")
    private final String accessToken;
    @Schema(requiredMode = Schema.RequiredMode.REQUIRED, description = "Opaque refresh token", example = "synthetic-refresh-token")
    private final String refreshToken;
    @Schema(requiredMode = Schema.RequiredMode.REQUIRED, description = "Access token type", allowableValues = "Bearer", example = "Bearer")
    private final String tokenType;
    @Schema(requiredMode = Schema.RequiredMode.REQUIRED, description = "Configured access token lifetime in seconds", example = "900")
    private final long expiresIn;
    @Schema(requiredMode = Schema.RequiredMode.REQUIRED, description = "Administrator-defined slug of the provisioned tenant", example = "company-a")
    private final String tenantSlug;

    public TenantProvisioningResponse(String accessToken, String refreshToken, String tokenType, long expiresIn,
            String tenantSlug) {
        this.accessToken = accessToken;
        this.refreshToken = refreshToken;
        this.tokenType = tokenType;
        this.expiresIn = expiresIn;
        this.tenantSlug = tenantSlug;
    }

    public String getAccessToken() { return accessToken; }
    public String getRefreshToken() { return refreshToken; }
    public String getTokenType() { return tokenType; }
    public long getExpiresIn() { return expiresIn; }
    public String getTenantSlug() { return tenantSlug; }
}
