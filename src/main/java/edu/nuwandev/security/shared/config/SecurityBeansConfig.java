package edu.nuwandev.security.shared.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * Bean definitions used by Spring Security and authentication endpoints.
 *
 * <p>This class provides the infrastructure beans that controllers/services typically depend on:
 * <ul>
 *   <li>{@link PasswordEncoder} to hash and verify passwords (BCrypt).</li>
 *   <li>{@link AuthenticationManager} to run username/password authentication through Spring Security.</li>
 * </ul>
 */
@Configuration
public class SecurityBeansConfig {

    /**
     * Password encoder used for persisting and verifying user passwords.
     *
     * <p>BCrypt is adaptive and should be preferred over fast hashes.
     */
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    /**
     * Exposes the {@link AuthenticationManager} built by Spring Security.
     *
     * <p>This manager delegates to configured authentication providers (e.g., DAO auth using {@code UserDetailsService}).
     * It is typically used by the login endpoint to perform authentication.
     */
    @Bean
    public AuthenticationManager authenticationManager(AuthenticationConfiguration config) throws Exception {
        return config.getAuthenticationManager();
    }
}
