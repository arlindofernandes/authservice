package com.auth.authservice.security;

import org.springframework.http.HttpMethod;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;

/**
 * Context-path-aware matchers for operations reserved to the platform administrator.
 */
public final class PlatformAdminRequestMatchers {
    public static final RequestMatcher TENANT_CREATION = PathPatternRequestMatcher.withDefaults()
            .matcher(HttpMethod.POST, "/admin/tenants");
    public static final RequestMatcher PROMETHEUS = PathPatternRequestMatcher.withDefaults()
            .matcher(HttpMethod.GET, "/actuator/prometheus");

    private PlatformAdminRequestMatchers() {
    }
}
