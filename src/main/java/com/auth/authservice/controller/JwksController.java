package com.auth.authservice.controller;

import java.util.Map;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import com.auth.authservice.service.JwtService;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.tags.Tag;

@RestController
@Tag(name = "Token verification", description = "Public keys used to verify access tokens")
public class JwksController {
    private final JwtService jwtService;

    public JwksController(JwtService jwtService) { this.jwtService = jwtService; }

    @GetMapping("/.well-known/jwks.json")
    @Operation(summary = "Get the JSON Web Key Set used to verify access tokens", description = "Authentication is not required. A supplied invalid Bearer token is rejected with invalid-token and a Bearer challenge; blacklist unavailability can return authentication-service-unavailable.")
    @ApiResponse(responseCode = "200", description = "Public JSON Web Key Set", content = @Content(mediaType = "application/json", schema = @Schema(type = "object")))
    @ApiResponse(responseCode = "401", ref = "#/components/responses/Unauthorized")
    @ApiResponse(responseCode = "500", ref = "#/components/responses/InternalServerError")
    @ApiResponse(responseCode = "503", ref = "#/components/responses/ServiceUnavailable")
    public Map<String, Object> jwks() { return jwtService.getJwkSet(); }
}
