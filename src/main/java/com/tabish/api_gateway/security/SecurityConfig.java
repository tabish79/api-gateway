package com.tabish.api_gateway.security;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.web.server.SecurityWebFilterChain;

@Configuration
@EnableWebFluxSecurity
public class SecurityConfig {

    private final JwtAuthenticationFilter jwtAuthenticationFilter;

    public SecurityConfig(JwtAuthenticationFilter jwtAuthenticationFilter) {
        this.jwtAuthenticationFilter = jwtAuthenticationFilter;
    }

    @Bean
    public SecurityWebFilterChain securityWebFilterChain(ServerHttpSecurity http) {
        return http
                .csrf(csrf -> csrf.disable()) // Microservices me CSRF disable rakhte hain
                .authorizeExchange(exchanges -> exchanges
                        // 🌟 SABSE IMPORTANT LINE: OPTIONS request ko bina token ke aane dein
                        .pathMatchers(HttpMethod.OPTIONS, "/**").permitAll()

                        // Auth endpoints ko allow karein taaki login ho sake
                        .pathMatchers("/auth/**").permitAll()

                        // Baaki saari requests ke liye token mandatory hai
                        .anyExchange().authenticated()
                )
                // Aapka custom JWT Filter yahan add hoga
                .addFilterAt(jwtAuthenticationFilter, org.springframework.security.config.web.server.SecurityWebFiltersOrder.AUTHENTICATION)
                .build();
    }
}