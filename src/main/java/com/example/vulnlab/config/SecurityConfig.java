package com.example.vulnlab.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.util.matcher.RequestMatcher;

@Configuration
@EnableMethodSecurity
public class SecurityConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        // El filtro CSRF de Spring solo protege las versiones corregidas v1 y v2.
        // El resto queda sin filtro: las v3 y v4 corregidas implementan su propia defensa.
        RequestMatcher csrfProtected = request -> {
            String path = request.getRequestURI().substring(request.getContextPath().length());
            return "POST".equals(request.getMethod())
                    && (path.equals("/api/csrf/v1/safe") || path.equals("/api/csrf/v2/safe"));
        };

        http
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/api/csrf/**", "/api/cwe862/**").authenticated()
                .anyRequest().permitAll())
            .csrf(csrf -> csrf.requireCsrfProtectionMatcher(csrfProtected))
            .httpBasic(Customizer.withDefaults())
            .formLogin(Customizer.withDefaults());
        return http.build();
    }

    /** Usuarios de prueba del laboratorio. */
    @Bean
    UserDetailsService users() {
        return new InMemoryUserDetailsManager(
                User.withUsername("alice").password("{noop}alice123").roles("USER").build(),
                User.withUsername("bob").password("{noop}bob123").roles("USER").build(),
                User.withUsername("admin").password("{noop}admin123").roles("ADMIN").build());
    }
}
