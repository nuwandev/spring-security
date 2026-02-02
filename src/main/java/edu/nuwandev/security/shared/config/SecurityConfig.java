package edu.nuwandev.security.shared.config;

import edu.nuwandev.security.shared.jwt.JwtAuthenticationFilter;
import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

@Configuration
@EnableMethodSecurity
@RequiredArgsConstructor
public class SecurityConfig {

    private static final String API_ANY = "/api/**";
    private static final String ADMIN = "ADMIN";
    private final JwtAuthenticationFilter jwtAuthFilter;

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) {
        http
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(auth -> auth
                        // public
                        .requestMatchers("/auth/**").permitAll()
                        // allow anyone to create an order for example
                        .requestMatchers(HttpMethod.POST, "/api/orders").permitAll()
                        // restrict POST/PUT/DELETE to ADMIN for API endpoints
                        .requestMatchers(HttpMethod.POST, API_ANY).hasRole(ADMIN)
                        .requestMatchers(HttpMethod.PUT, API_ANY).hasRole(ADMIN)
                        .requestMatchers(HttpMethod.DELETE, API_ANY).hasRole(ADMIN)
                        // others require auth
                        .anyRequest().authenticated()
                )
                .addFilterBefore(jwtAuthFilter, UsernamePasswordAuthenticationFilter.class);

        return http.build();
    }
}
