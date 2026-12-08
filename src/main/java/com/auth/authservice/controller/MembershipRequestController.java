package com.auth.authservice.controller;

import java.util.List;
import java.util.UUID;

import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.auth.authservice.dto.MembershipRequestResponse;
import com.auth.authservice.security.TenantContext;
import com.auth.authservice.service.MembershipRequestService;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.media.ArraySchema;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;

@RestController
@RequestMapping("/tenants/membership-requests")
@Tag(name = "Tenant membership", description = "Administrative membership request operations")
@SecurityRequirement(name = "bearerAuth")
public class MembershipRequestController {
    private final MembershipRequestService membershipRequestService;

    public MembershipRequestController(MembershipRequestService membershipRequestService) {
        this.membershipRequestService = membershipRequestService;
    }

    @GetMapping
    @PreAuthorize("hasRole('ADMIN') and hasAuthority('MEMBERSHIP_REQUEST_READ')")
    @Operation(summary = "List pending membership requests for the current tenant", description = "Requires ADMIN and MEMBERSHIP_REQUEST_READ. Results are restricted to the tenant in the authenticated Bearer token. Missing or invalid Bearer authentication returns a Bearer challenge.")
    @ApiResponse(responseCode = "200", description = "Pending membership requests", content = @Content(mediaType = "application/json", array = @ArraySchema(schema = @Schema(implementation = MembershipRequestResponse.class))))
    @ApiResponse(responseCode = "401", ref = "#/components/responses/Unauthorized")
    @ApiResponse(responseCode = "403", ref = "#/components/responses/Forbidden")
    @ApiResponse(responseCode = "500", ref = "#/components/responses/InternalServerError")
    @ApiResponse(responseCode = "503", ref = "#/components/responses/ServiceUnavailable")
    public List<MembershipRequestResponse> list() {
        return membershipRequestService.listForTenant(TenantContext.require());
    }

    @PostMapping("/{requestId}/approve")
    @PreAuthorize("hasRole('ADMIN') and hasAuthority('MEMBERSHIP_REQUEST_APPROVE')")
    @Operation(summary = "Approve a pending membership request", description = "Requires ADMIN and MEMBERSHIP_REQUEST_APPROVE. Only requests belonging to the authenticated tenant can be approved; a request outside that tenant returns membership-request-not-found. Missing or invalid Bearer authentication returns a Bearer challenge.")
    @ApiResponse(responseCode = "204", description = "Membership request approved", content = @Content)
    @ApiResponse(responseCode = "400", ref = "#/components/responses/BadRequest")
    @ApiResponse(responseCode = "401", ref = "#/components/responses/Unauthorized")
    @ApiResponse(responseCode = "403", ref = "#/components/responses/Forbidden")
    @ApiResponse(responseCode = "404", ref = "#/components/responses/NotFound")
    @ApiResponse(responseCode = "409", ref = "#/components/responses/Conflict")
    @ApiResponse(responseCode = "500", ref = "#/components/responses/InternalServerError")
    @ApiResponse(responseCode = "503", ref = "#/components/responses/ServiceUnavailable")
    public ResponseEntity<Void> approve(@PathVariable UUID requestId) {
        membershipRequestService.approve(requestId, TenantContext.require());
        return ResponseEntity.noContent().build();
    }
}
