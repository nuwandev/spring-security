package edu.nuwandev.security.features.auth.service;

import edu.nuwandev.security.features.auth.model.User;
import edu.nuwandev.security.features.auth.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

/**
 * Database-backed {@link UserDetailsService}.
 *
 * <p>Where it fits:
 * <ul>
 *   <li>Used by Spring Security during username/password authentication (login).</li>
 *   <li>Used by {@code JwtAuthenticationFilter} to resolve a JWT subject to a concrete principal + authorities.</li>
 * </ul>
 *
 * <p>Authorities are built from {@code Role} enum values (e.g. {@code ROLE_ADMIN}).
 * This enables rules like {@code hasRole("ADMIN")} (Spring automatically adds {@code ROLE_}).
 */
@Service
@RequiredArgsConstructor
public class AppUserDetailsService implements UserDetailsService {

    private final UserRepository userRepository;

    /**
     * Loads a user by username for authentication/authorization.
     *
     * <p>Called in two main scenarios:
     * <ul>
     *   <li>Login: the {@code AuthenticationManager} loads the user to verify the password.</li>
     *   <li>JWT requests: the filter loads the user to attach authorities to the SecurityContext.</li>
     * </ul>
     *
     * <p>Side effects: performs a database lookup.
     */
    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new UsernameNotFoundException("User not found"));

        var authorities = user.getRoles().stream()
                .map(role -> new SimpleGrantedAuthority(role.name()))
                .toList();

        return new org.springframework.security.core.userdetails.User(
                user.getUsername(),
                user.getPassword(),
                authorities
        );
    }
}
