package edu.nuwandev.security.features.auth.controller;

import edu.nuwandev.security.features.auth.dto.AuthResponse;
import edu.nuwandev.security.features.auth.dto.LoginRequest;
import edu.nuwandev.security.features.auth.dto.RefreshTokenRequest;
import edu.nuwandev.security.features.auth.dto.RegisterRequest;
import edu.nuwandev.security.features.auth.model.RefreshToken;
import edu.nuwandev.security.features.auth.model.Role;
import edu.nuwandev.security.features.auth.model.User;
import edu.nuwandev.security.features.auth.repository.RefreshTokenRepository;
import edu.nuwandev.security.features.auth.repository.UserRepository;
import edu.nuwandev.security.shared.jwt.JwtService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.Set;

/**
 * Authentication API endpoints.
 *
 * <p>Responsibilities:
 * <ul>
 *   <li>Register new users (persist credentials and roles).</li>
 *   <li>Authenticate username/password via Spring Security and issue JWT tokens.</li>
 *   <li>Refresh access tokens using server-stored refresh tokens.</li>
 *   <li>Logout by revoking a refresh token record.</li>
 * </ul>
 *
 * <p>Where it fits in the request lifecycle:
 * <ul>
 *   <li>These endpoints are public (per {@code SecurityConfig}: {@code /auth/**} is {@code permitAll}).</li>
 *   <li>JWT validation for other endpoints is performed by {@code JwtAuthenticationFilter}.</li>
 * </ul>
 */
@RestController
@RequestMapping("/auth")
@RequiredArgsConstructor
public class AuthController {

    private final AuthenticationManager authManager;
    private final UserRepository userRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;

    /**
     * Registers a user.
     *
     * <p>Side effects:
     * <ul>
     *   <li>Writes a new {@link User} record to the database.</li>
     *   <li>Hashes the password using {@link PasswordEncoder} before persisting.</li>
     * </ul>
     */
    @PostMapping("/register")
    public ResponseEntity<String> register(@RequestBody RegisterRequest req) {
        if (req.getUsername() == null || req.getPassword() == null) {
            return ResponseEntity.badRequest().body("username and password are required");
        }

        if (userRepository.findByUsername(req.getUsername()).isPresent()) {
            return ResponseEntity.badRequest().body("username taken");
        }

        // Note: for learning/demo purposes, role selection is controlled by request payload.
        Role role = "ADMIN".equalsIgnoreCase(req.getRole()) ? Role.ROLE_ADMIN : Role.ROLE_CUSTOMER;

        User u = User.builder()
                .username(req.getUsername())
                .password(passwordEncoder.encode(req.getPassword()))
                .roles(Set.of(role))
                .build();

        userRepository.save(u);
        return ResponseEntity.ok("registered");
    }

    /**
     * Logs a user in (username/password) and returns access + refresh tokens.
     *
     * <p>Called when a client wants to obtain the initial bearer token.
     *
     * <p>Side effects:
     * <ul>
     *   <li>Delegates authentication to Spring Security via {@link AuthenticationManager}.</li>
     *   <li>Creates and persists a {@link RefreshToken} record for later refresh/revocation.</li>
     * </ul>
     */
    @PostMapping("/login")
    public ResponseEntity<AuthResponse> login(@RequestBody LoginRequest req) {
        Authentication auth = authManager.authenticate(
                new UsernamePasswordAuthenticationToken(req.getUsername(), req.getPassword())
        );

        var principal = auth.getPrincipal();
        var userDetails = (org.springframework.security.core.userdetails.User) principal;

        var roles = userDetails.getAuthorities().stream()
                .map(a -> a.getAuthority())
                .toList();

        String accessToken = jwtService.generateAccessToken(userDetails.getUsername(), roles);
        String refreshTokenString = jwtService.createRefreshTokenString();

        User userEntity = userRepository.findByUsername(userDetails.getUsername())
                .orElseThrow();

        RefreshToken refreshToken = RefreshToken.builder()
                .token(refreshTokenString)
                .user(userEntity)
                .expiryDate(Instant.now().plusSeconds(jwtService.getRefreshTokenExpirySeconds()))
                .build();
        refreshTokenRepository.save(refreshToken);

        return ResponseEntity.ok(new AuthResponse(accessToken, refreshTokenString));
    }

    /**
     * Exchanges a valid refresh token for a new access token.
     *
     * <p>Side effects:
     * <ul>
     *   <li>Reads refresh token record from DB.</li>
     *   <li>Deletes the refresh token record if it is expired.</li>
     * </ul>
     */
    @PostMapping("/refresh")
    public ResponseEntity<?> refresh(@RequestBody RefreshTokenRequest req) {
        if (req.getRefreshToken() == null) {
            return ResponseEntity.badRequest().body("refreshToken is required");
        }

        return refreshTokenRepository.findByToken(req.getRefreshToken())
                .map(rt -> {
                    if (rt.getExpiryDate().isBefore(Instant.now())) {
                        refreshTokenRepository.delete(rt);
                        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("refresh token expired");
                    }
                    User user = rt.getUser();
                    var roles = user.getRoles().stream().map(Role::name).toList();
                    String newAccess = jwtService.generateAccessToken(user.getUsername(), roles);
                    return ResponseEntity.ok(new AuthResponse(newAccess, rt.getToken()));
                })
                .orElseGet(() -> ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("invalid refresh token"));
    }

    /**
     * Logs a user out by revoking a refresh token.
     *
     * <p>Important:
     * <ul>
     *   <li>This does not invalidate existing access tokens (stateless JWT). Access tokens expire naturally.</li>
     *   <li>Revocation prevents using the refresh token to obtain new access tokens.</li>
     * </ul>
     *
     * <p>Side effects: deletes a refresh token record if found.
     */
    @PostMapping("/logout")
    public ResponseEntity<String> logout(@RequestBody RefreshTokenRequest req) {
        if (req.getRefreshToken() != null) {
            refreshTokenRepository.findByToken(req.getRefreshToken())
                    .ifPresent(refreshTokenRepository::delete);
        }
        return ResponseEntity.ok("logged out");
    }
}
