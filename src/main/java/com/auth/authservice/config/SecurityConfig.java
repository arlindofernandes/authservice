package com.auth.authservice.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.context.SecurityContextHolderFilter;

import com.auth.authservice.security.JwtAuthenticationFilter;
import com.auth.authservice.security.PlatformAdminAuthenticationFilter;
import com.auth.authservice.security.PlatformAdminRequestMatchers;
import com.auth.authservice.security.ProblemDetailAccessDeniedHandler;
import com.auth.authservice.security.ProblemDetailAuthenticationEntryPoint;
import com.auth.authservice.security.RateLimitFilter;
import com.auth.authservice.security.RequestCorrelationFilter;

@Configuration
@EnableMethodSecurity
public class SecurityConfig {

    private final JwtAuthenticationFilter jwtAuthenticationFilter;
    private final PlatformAdminAuthenticationFilter platformAdminAuthenticationFilter;
    private final RateLimitFilter rateLimitFilter;
    private final RequestCorrelationFilter requestCorrelationFilter;
    private final ProblemDetailAuthenticationEntryPoint problemDetailAuthenticationEntryPoint;
    private final ProblemDetailAccessDeniedHandler problemDetailAccessDeniedHandler;

    public SecurityConfig(JwtAuthenticationFilter jwtAuthenticationFilter,
            PlatformAdminAuthenticationFilter platformAdminAuthenticationFilter, RateLimitFilter rateLimitFilter,
            RequestCorrelationFilter requestCorrelationFilter,
            ProblemDetailAuthenticationEntryPoint problemDetailAuthenticationEntryPoint,
            ProblemDetailAccessDeniedHandler problemDetailAccessDeniedHandler) {
        this.jwtAuthenticationFilter = jwtAuthenticationFilter;
        this.platformAdminAuthenticationFilter = platformAdminAuthenticationFilter;
        this.rateLimitFilter = rateLimitFilter;
        this.requestCorrelationFilter = requestCorrelationFilter;
        this.problemDetailAuthenticationEntryPoint = problemDetailAuthenticationEntryPoint;
        this.problemDetailAccessDeniedHandler = problemDetailAccessDeniedHandler;
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {

        http
                .csrf(csrf -> csrf.disable())
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/auth/login", "/auth/refresh", "/auth/membership-requests")
                        .permitAll()
                        .requestMatchers("/swagger-ui/**", "/swagger-ui.html", "/v3/api-docs/**").permitAll()
                        .requestMatchers("/actuator/health/**").permitAll()
                        .requestMatchers("/.well-known/jwks.json").permitAll()
                        .requestMatchers(
                                PlatformAdminRequestMatchers.TENANT_CREATION,
                                PlatformAdminRequestMatchers.PROMETHEUS).hasRole("PLATFORM_ADMIN")
                        .requestMatchers("/auth/logout").authenticated()
                        .anyRequest().authenticated())
                .exceptionHandling(ex -> ex
                        .authenticationEntryPoint(problemDetailAuthenticationEntryPoint)
                        .accessDeniedHandler(problemDetailAccessDeniedHandler))
                .addFilterBefore(requestCorrelationFilter, SecurityContextHolderFilter.class)
                .addFilterBefore(rateLimitFilter, SecurityContextHolderFilter.class)
                .addFilterAfter(platformAdminAuthenticationFilter, SecurityContextHolderFilter.class)
                .addFilterBefore(jwtAuthenticationFilter,
                        UsernamePasswordAuthenticationFilter.class);

        return http.build();
    }

    @Bean
    AuthenticationManager authenticationManager(
            AuthenticationConfiguration configuration) throws Exception {

        return configuration.getAuthenticationManager();
    }
}
