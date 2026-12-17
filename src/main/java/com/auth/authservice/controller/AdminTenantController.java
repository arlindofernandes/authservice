package com.auth.authservice.controller;

import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import com.auth.authservice.dto.RegisterRequest;
import com.auth.authservice.dto.TenantProvisioningResponse;
import com.auth.authservice.service.AuthService;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;

@RestController
@RequestMapping("/admin/tenants")
@Tag(name = "Platform administration", description = "Platform-level tenant administration")
@SecurityRequirement(name = "platformAdminToken")
public class AdminTenantController {
    private final AuthService authService;

    public AdminTenantController(AuthService authService) { this.authService = authService; }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    @PreAuthorize("hasRole('PLATFORM_ADMIN')")
    @Operation(summary = "Create a tenant and its initial administrator", description = "Requires the platform administrator token and PLATFORM_ADMIN role. Tenant names may be repeated; the administrator must provide a unique slug. Duplicate slugs return resource-conflict. Issues an access and refresh token for the initial administrator. Missing or invalid platform credentials return invalid-platform-admin-token with WWW-Authenticate: AdminToken. A supplied invalid Bearer token can also be rejected with a Bearer challenge; blacklist unavailability can return authentication-service-unavailable.")
    @ApiResponse(responseCode = "201", description = "Tenant and administrator created", content = @Content(mediaType = "application/json", schema = @Schema(implementation = TenantProvisioningResponse.class)))
    @ApiResponse(responseCode = "400", ref = "#/components/responses/BadRequest")
    @ApiResponse(responseCode = "401", ref = "#/components/responses/Unauthorized")
    @ApiResponse(responseCode = "409", ref = "#/components/responses/Conflict")
    @ApiResponse(responseCode = "429", ref = "#/components/responses/TooManyRequests")
    @ApiResponse(responseCode = "500", ref = "#/components/responses/InternalServerError")
    @ApiResponse(responseCode = "503", ref = "#/components/responses/ServiceUnavailable")
    public TenantProvisioningResponse registerTenant(@Valid @RequestBody RegisterRequest request) {
        return authService.register(request);
    }
}
