package com.auth.authservice.controller;

import java.security.Principal;
import java.util.UUID;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.auth.authservice.dto.AuthResponse;
import com.auth.authservice.dto.LoginRequest;
import com.auth.authservice.dto.MembershipRequestCreateRequest;
import com.auth.authservice.dto.MembershipRequestResponse;
import com.auth.authservice.dto.RefreshRequest;
import com.auth.authservice.security.TenantContext;
import com.auth.authservice.service.AuthService;
import com.auth.authservice.service.MembershipRequestService;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;

@RestController
@RequestMapping("/auth")
@Tag(name = "Authentication", description = "Login, token refresh, logout, and membership requests")
public class AuthController {

    private final AuthService authService;
    private final MembershipRequestService membershipRequestService;

    public AuthController(AuthService authService, MembershipRequestService membershipRequestService) {
        this.authService = authService;
        this.membershipRequestService = membershipRequestService;
    }

    @PostMapping("/login")
    @Operation(summary = "Authenticate with tenant slug, email and password", description = "Issues an access token and an opaque refresh token. expiresIn is the configured access token lifetime in seconds. Invalid credentials return invalid-credentials. Authentication is not required, but a supplied invalid Bearer token is rejected with invalid-token and a Bearer challenge; blacklist unavailability can return authentication-service-unavailable.")
    @ApiResponse(responseCode = "200", description = "Token pair issued", content = @Content(mediaType = "application/json", schema = @Schema(implementation = AuthResponse.class)))
    @ApiResponse(responseCode = "400", ref = "#/components/responses/BadRequest")
    @ApiResponse(responseCode = "401", ref = "#/components/responses/Unauthorized")
    @ApiResponse(responseCode = "429", ref = "#/components/responses/TooManyRequests")
    @ApiResponse(responseCode = "500", ref = "#/components/responses/InternalServerError")
    @ApiResponse(responseCode = "503", ref = "#/components/responses/ServiceUnavailable")
    public AuthResponse login(@Valid @RequestBody LoginRequest request) {

        return authService.login(request);

    }

    @PostMapping("/refresh")
    @Operation(summary = "Rotate a refresh token and issue a new token pair", description = "A successful refresh invalidates the submitted single-use refresh token and issues a new access and refresh token. Each refresh token expires seven days after issuance. Reuse of a used or revoked token revokes the user's remaining non-revoked refresh tokens. Invalid, expired or reused tokens return invalid-refresh-token. Replace the stored refresh token after success. expiresIn is the configured access token lifetime in seconds. Authentication is not required; a supplied invalid Bearer token is rejected with invalid-token and a Bearer challenge, and blacklist unavailability can return authentication-service-unavailable.")
    @ApiResponse(responseCode = "200", description = "Token pair rotated", content = @Content(mediaType = "application/json", schema = @Schema(implementation = AuthResponse.class)))
    @ApiResponse(responseCode = "400", ref = "#/components/responses/BadRequest")
    @ApiResponse(responseCode = "401", ref = "#/components/responses/Unauthorized")
    @ApiResponse(responseCode = "429", ref = "#/components/responses/TooManyRequests")
    @ApiResponse(responseCode = "500", ref = "#/components/responses/InternalServerError")
    @ApiResponse(responseCode = "503", ref = "#/components/responses/ServiceUnavailable")
    public AuthResponse refresh(@Valid @RequestBody RefreshRequest request) {
        return authService.refreshToken(request);
    }

    @PostMapping("/membership-requests")
    @Operation(summary = "Request membership in an existing tenant", description = "Authentication is not required. An unknown tenant returns invalid-credentials. A supplied invalid Bearer token is rejected with invalid-token and a Bearer challenge; blacklist unavailability can return authentication-service-unavailable.")
    @ApiResponse(responseCode = "202", description = "Membership request accepted", content = @Content(mediaType = "application/json", schema = @Schema(implementation = MembershipRequestResponse.class)))
    @ApiResponse(responseCode = "400", ref = "#/components/responses/BadRequest")
    @ApiResponse(responseCode = "401", ref = "#/components/responses/Unauthorized")
    @ApiResponse(responseCode = "409", ref = "#/components/responses/Conflict")
    @ApiResponse(responseCode = "429", ref = "#/components/responses/TooManyRequests")
    @ApiResponse(responseCode = "500", ref = "#/components/responses/InternalServerError")
    @ApiResponse(responseCode = "503", ref = "#/components/responses/ServiceUnavailable")
    public ResponseEntity<MembershipRequestResponse> requestMembership(
            @Valid @RequestBody MembershipRequestCreateRequest request) {
        return ResponseEntity.accepted().body(membershipRequestService.requestMembership(request));
    }

    @PostMapping("/logout")
    @Operation(summary = "Revoke the current access and refresh tokens", description = "Requires a valid Bearer access token and a valid refresh token belonging to the authenticated user and tenant. An expired access token is rejected with invalid-token and a Bearer challenge before logout; it cannot be used to revoke the refresh token. A successful logout revokes the refresh token and blacklists the access token for its remaining lifetime. An invalid refresh token returns invalid-refresh-token without necessarily issuing an authentication challenge.")
    @ApiResponse(responseCode = "204", description = "Tokens revoked", content = @Content)
    @ApiResponse(responseCode = "400", ref = "#/components/responses/BadRequest")
    @ApiResponse(responseCode = "401", ref = "#/components/responses/Unauthorized")
    @ApiResponse(responseCode = "500", ref = "#/components/responses/InternalServerError")
    @ApiResponse(responseCode = "503", ref = "#/components/responses/ServiceUnavailable")
    @SecurityRequirement(name = "bearerAuth")
    public ResponseEntity<Void> logout(
            HttpServletRequest request,
            @Valid @RequestBody RefreshRequest refreshRequest,
            Principal principal) {

        UUID tenantId = TenantContext.require();

        authService.logout(
                request,
                principal.getName(),
                tenantId,
                refreshRequest);

        return ResponseEntity.noContent().build();
    }

}
