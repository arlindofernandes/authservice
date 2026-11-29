package com.auth.authservice.controller;

import org.springframework.context.annotation.Profile;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Test-only authorization targets. This class is compiled only into test classes
 * and is never included in the production artifact.
 */
@RestController
@Profile("test")
public class TestAuthorizationController {

    @GetMapping("/api/user")
    @PreAuthorize("hasRole('USER')")
    public String user() {
        return "user-access";
    }

    @GetMapping("/api/admin")
    @PreAuthorize("hasRole('ADMIN')")
    public String admin() {
        return "admin-access";
    }
}
