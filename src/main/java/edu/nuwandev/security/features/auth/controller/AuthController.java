package edu.nuwandev.security.features.auth.controller;

import edu.nuwandev.security.features.auth.dto.*;
import edu.nuwandev.security.features.auth.model.RefreshToken;
import edu.nuwandev.security.features.auth.model.Role;
import edu.nuwandev.security.features.auth.model.User;
import edu.nuwandev.security.features.auth.repository.RefreshTokenRepository;
import edu.nuwandev.security.features.auth.repository.UserRepository;
import edu.nuwandev.security.shared.jwt.JwtService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Authentication API endpoints.
 *
 * <h2>What this controller does</h2>
 * <ul>
 *   <li><b>Register</b>: creates a new DB user with a BCrypt-hashed password and safe default roles.</li>
 *   <li><b>Login</b>: delegates credential verification to Spring Security and issues JWT access + refresh tokens.</li>
 *   <li><b>Refresh</b>: validates a refresh token server-side (DB lookup + expiry) and issues a new access token.</li>
 *   <li><b>Logout</b>: revokes (deletes) a refresh-token record.</li>
 * </ul>
 *
 * <h2>Important security notes</h2>
 * <ul>
 *   <li>Endpoints under {@code /auth/**} are expected to be {@code permitAll} in {@code SecurityConfig}.</li>
 *   <li>Access tokens are stateless JWTs; logout does <b>not</b> invalidate existing access tokens.</li>
 *   <li>Refresh tokens are stored server-side in the DB, allowing revocation and expiry enforcement.</li>
 * </ul>
 *
 * <h2>Response contract</h2>
 * Every response is a JSON object shaped like:
 * <pre>
 * { "status": 200, "message": "...", "code": "OPTIONAL", "data": { ... }, "timestamp": "..." }
 * </pre>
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
     * Safety switch controlling whether ADMIN can be granted via the public registration endpoint.
     *
     * <p>Default: false.
     */
    @Value("${security.auth.allow-admin-registration:false}")
    private boolean allowAdminRegistration;

    /**
     * Registers a new user.
     *
     * <p>Validation:
     * <ul>
     *   <li>Rejects duplicate usernames/emails.</li>
     *   <li>Hashes password with BCrypt before persisting.</li>
     *   <li>Assigns {@code ROLE_CUSTOMER} by default.</li>
     *   <li>Allows {@code ROLE_ADMIN} only if explicitly enabled via config.</li>
     * </ul>
     */
    @PostMapping("/register")
    public ResponseEntity<ApiResponse<RegisterResponse>> register(@Valid @RequestBody RegisterRequest req) {
        String username = req.getUsername().trim();
        String email = req.getEmail().trim();

        if (userRepository.existsByUsernameIgnoreCase(username)) {
            return ResponseEntity.status(HttpStatus.CONFLICT)
                    .body(ApiResponse.error(409, "Username already exists", "USERNAME_EXISTS"));
        }
        if (userRepository.existsByEmailIgnoreCase(email)) {
            return ResponseEntity.status(HttpStatus.CONFLICT)
                    .body(ApiResponse.error(409, "Email already exists", "EMAIL_EXISTS"));
        }

        Role assignedRole = Role.ROLE_CUSTOMER;
        if (req.getRole() == Role.ROLE_ADMIN) {
            if (!allowAdminRegistration) {
                return ResponseEntity.status(HttpStatus.FORBIDDEN)
                        .body(ApiResponse.error(403, "Not allowed to register as ADMIN. Set security.auth.allow-admin-registration=true in application.yml", "ROLE_NOT_ALLOWED"));
            }
            assignedRole = Role.ROLE_ADMIN;
        } else if (req.getRole() != null && req.getRole() != Role.ROLE_CUSTOMER) {
            // If an invalid/unsupported role is provided, default to CUSTOMER
            assignedRole = Role.ROLE_CUSTOMER;
        }

        User user = User.builder()
                .username(username)
                .email(email)
                .password(passwordEncoder.encode(req.getPassword()))
                .roles(Set.of(assignedRole))
                .build();

        User saved = userRepository.save(user);

        RegisterResponse payload = new RegisterResponse(
                saved.getId(),
                saved.getUsername(),
                saved.getEmail(),
                saved.getRoles().stream().map(Role::name).collect(Collectors.toSet())
        );

        return ResponseEntity.status(HttpStatus.CREATED)
                .body(ApiResponse.success(201, "Registration successful", payload));
    }

    /**
     * Logs a user in and returns access + refresh tokens.
     */
    @PostMapping("/login")
    public ResponseEntity<ApiResponse<TokenResponse>> login(@Valid @RequestBody LoginRequest req) {
        try {
            Authentication auth = authManager.authenticate(
                    new UsernamePasswordAuthenticationToken(req.getUsername(), req.getPassword())
            );

            var userDetails = (org.springframework.security.core.userdetails.User) auth.getPrincipal();

            List<String> roles = userDetails.getAuthorities().stream()
                    .map(org.springframework.security.core.GrantedAuthority::getAuthority)
                    .toList();

            String accessToken = jwtService.generateAccessToken(userDetails.getUsername(), roles);
            String refreshTokenString = jwtService.createRefreshTokenString();

            User userEntity = userRepository.findByUsername(userDetails.getUsername())
                    .orElseThrow(() -> new UsernameNotFoundException("User record not found"));

            RefreshToken refreshToken = RefreshToken.builder()
                    .token(refreshTokenString)
                    .user(userEntity)
                    .expiryDate(Instant.now().plusSeconds(jwtService.getRefreshTokenExpirySeconds()))
                    .build();
            refreshTokenRepository.save(refreshToken);

            TokenResponse payload = new TokenResponse(
                    "Bearer",
                    accessToken,
                    jwtService.getAccessTokenExpirySeconds(),
                    refreshTokenString,
                    roles
            );

            return ResponseEntity.ok(ApiResponse.success(200, "Login successful", payload));
        } catch (BadCredentialsException ex) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(ApiResponse.error(401, "Invalid username or password", "INVALID_CREDENTIALS"));
        } catch (UsernameNotFoundException ex) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(ApiResponse.error(401, "User not found", "USER_NOT_FOUND"));
        }
    }

    /**
     * Exchanges a valid refresh token for a new access token.
     *
     * <p>Server-side validation: DB lookup + expiry check + revocation if expired.
     */
    @PostMapping("/refresh")
    @Transactional
    public ResponseEntity<ApiResponse<TokenResponse>> refresh(@Valid @RequestBody RefreshTokenRequest req) {
        return refreshTokenRepository.findByToken(req.getRefreshToken())
                .map((RefreshToken rt) -> {
                    if (rt.getExpiryDate() != null && rt.getExpiryDate().isBefore(Instant.now())) {
                        refreshTokenRepository.delete(rt);
                        ApiResponse<TokenResponse> body = ApiResponse.error(401, "Refresh token expired", "REFRESH_TOKEN_EXPIRED");
                        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(body);
                    }

                    User user = rt.getUser();
                    if (user == null) {
                        refreshTokenRepository.delete(rt);
                        ApiResponse<TokenResponse> body = ApiResponse.error(401, "Invalid refresh token", "INVALID_REFRESH_TOKEN");
                        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(body);
                    }

                    List<String> roles = user.getRoles().stream().map(Role::name).toList();
                    String newAccess = jwtService.generateAccessToken(user.getUsername(), roles);

                    TokenResponse payload = new TokenResponse(
                            "Bearer",
                            newAccess,
                            jwtService.getAccessTokenExpirySeconds(),
                            rt.getToken(),
                            roles
                    );

                    return ResponseEntity.ok(ApiResponse.success(200, "Token refreshed", payload));
                })
                .orElseGet(() -> {
                    ApiResponse<TokenResponse> body = ApiResponse.error(401, "Invalid refresh token", "INVALID_REFRESH_TOKEN");
                    return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(body);
                });
    }

    /**
     * Logs a user out by revoking a refresh token.
     */
    @PostMapping("/logout")
    public ResponseEntity<ApiResponse<Void>> logout(@Valid @RequestBody RefreshTokenRequest req) {
        refreshTokenRepository.findByToken(req.getRefreshToken())
                .ifPresent(refreshTokenRepository::delete);

        return ResponseEntity.ok(ApiResponse.success(200, "Logged out", null));
    }
}
