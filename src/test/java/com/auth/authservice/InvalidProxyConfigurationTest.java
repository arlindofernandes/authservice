package com.auth.authservice;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import org.apache.catalina.valves.RemoteIpValve;

class InvalidProxyConfigurationTest {
    @Test
    void invalidRemoteIpRegexIsRejectedByTomcatConfiguration() {
        assertThatThrownBy(() -> new RemoteIpValve().setInternalProxies("["))
                .isInstanceOf(java.util.regex.PatternSyntaxException.class)
                .hasMessageContaining("Unclosed character class");
    }
}
