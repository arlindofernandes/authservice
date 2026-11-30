package com.auth.authservice;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.apache.catalina.valves.RemoteIpValve;
import org.junit.jupiter.api.Test;

/**
 * Isolated bootstrap guard: Tomcat compiles the configured expression while
 * the server valve is being configured, before it can accept requests.
 */
class ProxyPendingScenariosIntegrationTest {
    @Test
    void invalidRegexIsRejectedDuringTomcatValveConfiguration() {
        assertThatThrownBy(() -> new RemoteIpValve().setTrustedProxies("["))
                .isInstanceOf(java.util.regex.PatternSyntaxException.class);
    }
}
