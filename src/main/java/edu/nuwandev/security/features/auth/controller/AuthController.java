package edu.nuwandev.security.features.auth.controller;

import edu.nuwandev.security.features.auth.dto.*;
import edu.nuwandev.security.features.auth.model.RefreshToken;
import edu.nuwandev.security.features.auth.model.Role;
import edu.nuwandev.security.features.auth.model.User;
import edu.nuwandev.security.features.auth.repository.RefreshTokenRepository;
import edu.nuwandev.security.features.auth.repository.UserRepository;
import edu.nuwandev.security.shared.jwt.JwtService;
import edu.nuwandev.security.util.CookieUtil;
import jakarta.servlet.http.HttpServletResponse;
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
        }
        // For null or any other role value (including ROLE_CUSTOMER), defaults to ROLE_CUSTOMER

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
     *
     * <h3>Why we do this:</h3>
     * <ul>
     *   <li><b>Authentication Manager:</b> Spring Security validates credentials against the database</li>
     *   <li><b>JWT Generation:</b> Stateless tokens allow the API to scale horizontally without session storage</li>
     *   <li><b>Refresh Token in DB:</b> Enables server-side revocation (logout works immediately)</li>
     *   <li><b>HTTP-only Cookies:</b> Prevents XSS attacks - JavaScript cannot steal tokens</li>
     *   <li><b>Response Body + Cookies:</b> Backward compatibility for different client types</li>
     * </ul>
     *
     * @param req Login credentials (username, password)
     * @param response HTTP response where cookies will be set
     * @return Access token + refresh token in both cookies and response body
     */
    @PostMapping("/login")
    public ResponseEntity<ApiResponse<TokenResponse>> login(
            @Valid @RequestBody LoginRequest req,
            HttpServletResponse response
    ) {
        try {
            // Step 1: Authenticate using Spring Security's AuthenticationManager
            // WHY: Delegates to UserDetailsService + PasswordEncoder for secure credential verification
            Authentication auth = authManager.authenticate(
                    new UsernamePasswordAuthenticationToken(req.getUsername(), req.getPassword())
            );

            var userDetails = (org.springframework.security.core.userdetails.User) auth.getPrincipal();

            // Step 2: Extract roles from authenticated user
            // WHY: Roles are embedded in JWT for stateless authorization checks
            List<String> roles = userDetails.getAuthorities().stream()
                    .map(org.springframework.security.core.GrantedAuthority::getAuthority)
                    .toList();

            // Step 3: Generate access token (short-lived, stateless)
            // WHY: Short expiry (15 min) limits exposure if token is compromised
            String accessToken = jwtService.generateAccessToken(userDetails.getUsername(), roles);

            // Step 4: Generate refresh token (long-lived, stored in DB)
            // WHY: Allows obtaining new access tokens without re-authenticating
            String refreshTokenString = jwtService.createRefreshTokenString();

            // Step 5: Load full user entity from database
            // WHY: Need to associate refresh token with user for later validation
            User userEntity = userRepository.findByUsername(userDetails.getUsername())
                    .orElseThrow(() -> new UsernameNotFoundException("User record not found"));

            // Step 6: Delete any existing refresh tokens for this user (optional: single device login)
            // WHY: Prevents unlimited refresh token accumulation in database
            // SECURITY NOTE: Comment out if you want multi-device support
            refreshTokenRepository.findByUser(userEntity).ifPresent(refreshTokenRepository::delete);

            // Step 7: Save new refresh token to database
            // WHY: Server-side storage enables revocation (logout) and expiry enforcement
            RefreshToken refreshToken = RefreshToken.builder()
                    .token(refreshTokenString)
                    .user(userEntity)
                    .expiryDate(Instant.now().plusSeconds(jwtService.getRefreshTokenExpirySeconds()))
                    .build();
            refreshTokenRepository.save(refreshToken);

            // Step 8: Set tokens as HTTP-only cookies
            // WHY: Browser automatically sends cookies, and JavaScript cannot access them (XSS protection)
            CookieUtil.addAccessTokenCookie(response, accessToken, (int) jwtService.getAccessTokenExpirySeconds());
            CookieUtil.addRefreshTokenCookie(response, refreshTokenString, (int) jwtService.getRefreshTokenExpirySeconds());

            // Step 9: Also return tokens in response body
            // WHY: Backward compatibility for clients that prefer manual token management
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
     * Exchanges a valid refresh token for a NEW access token AND a NEW refresh token.
     *
     * <h3>Why we do this:</h3>
     * <ul>
     *   <li><b>Read from Cookie:</b> Browser sends token automatically - no manual management needed</li>
     *   <li><b>DB Validation:</b> Ensures token hasn't been revoked (logout) or expired</li>
     *   <li><b>Rotate Refresh Token:</b> Security best practice - limits exposure if token is stolen</li>
     *   <li><b>Delete Old Token:</b> Prevents old refresh tokens from being reused (token rotation)</li>
     *   <li><b>Return New Tokens:</b> Client gets fresh credentials without re-authenticating</li>
     * </ul>
     *
     * <h3>Security - Refresh Token Rotation:</h3>
     * <p>
     * Instead of reusing the same refresh token forever, we generate a NEW refresh token on each refresh.
     * This prevents token theft scenarios:
     * <ul>
     *   <li>Attacker steals refresh token → uses it → gets new tokens</li>
     *   <li>Legitimate user tries to use OLD token → FAILS (deleted from DB)</li>
     *   <li>System detects reuse attempt → potential security breach → can revoke all tokens</li>
     * </ul>
     *
     * <h3>Why store refresh tokens in the database:</h3>
     * <ul>
     *   <li><b>Immediate Revocation:</b> Logout deletes token - works instantly</li>
     *   <li><b>Expiry Enforcement:</b> DB stores expiry date - can't be forged</li>
     *   <li><b>Audit Trail:</b> Can see when/how tokens are used</li>
     *   <li><b>Multi-device Control:</b> Can revoke specific devices</li>
     *   <li><b>Security Monitoring:</b> Detect unusual refresh patterns</li>
     * </ul>
     *
     * @param req Refresh token from request body (optional - reads from cookie if not provided)
     * @param request HTTP request to extract refresh token cookie
     * @param response HTTP response where new token cookies will be set
     * @return New access token + new refresh token in both cookies and response body
     */
    @PostMapping("/refresh")
    @Transactional
    public ResponseEntity<ApiResponse<TokenResponse>> refresh(
            @Valid @RequestBody(required = false) RefreshTokenRequest req,
            jakarta.servlet.http.HttpServletRequest request,
            HttpServletResponse response
    ) {
        // Step 1: Extract refresh token from cookie (preferred) or request body (fallback)
        // WHY: Cookie-based is more secure (HTTP-only), but support body for backward compatibility
        String refreshTokenString = null;
        jakarta.servlet.http.Cookie[] cookies = request.getCookies();
        if (cookies != null) {
            for (jakarta.servlet.http.Cookie cookie : cookies) {
                if ("refreshToken".equals(cookie.getName())) {
                    refreshTokenString = cookie.getValue();
                    break;
                }
            }
        }
        if (refreshTokenString == null && req != null) {
            refreshTokenString = req.getRefreshToken();
        }

        if (refreshTokenString == null) {
            CookieUtil.deleteAuthCookies(response);
            ApiResponse<TokenResponse> body = ApiResponse.error(400, "Refresh token required", "MISSING_REFRESH_TOKEN");
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(body);
        }

        // Step 2: Look up refresh token in database
        // WHY: Server-side validation ensures token hasn't been revoked
        final String finalRefreshTokenString = refreshTokenString;
        return refreshTokenRepository.findByToken(finalRefreshTokenString)
                .map((RefreshToken oldRefreshToken) -> {
                    // Step 3: Check if token has expired
                    // WHY: Even if JWT signature is valid, we enforce expiry from DB (source of truth)
                    if (oldRefreshToken.getExpiryDate() != null && oldRefreshToken.getExpiryDate().isBefore(Instant.now())) {
                        refreshTokenRepository.delete(oldRefreshToken);
                        CookieUtil.deleteAuthCookies(response);
                        ApiResponse<TokenResponse> body = ApiResponse.error(401, "Refresh token expired", "REFRESH_TOKEN_EXPIRED");
                        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(body);
                    }

                    // Step 4: Validate user still exists
                    // WHY: User might have been deleted from database
                    User user = oldRefreshToken.getUser();
                    if (user == null) {
                        refreshTokenRepository.delete(oldRefreshToken);
                        CookieUtil.deleteAuthCookies(response);
                        ApiResponse<TokenResponse> body = ApiResponse.error(401, "Invalid refresh token", "INVALID_REFRESH_TOKEN");
                        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(body);
                    }

                    // Step 5: Generate NEW access token
                    // WHY: Access token expired, need fresh one with updated claims
                    List<String> roles = user.getRoles().stream().map(Role::name).toList();
                    String newAccessToken = jwtService.generateAccessToken(user.getUsername(), roles);

                    // Step 6: Generate NEW refresh token (REFRESH TOKEN ROTATION)
                    // WHY: Security best practice - prevents reuse of stolen tokens
                    String newRefreshTokenString = jwtService.createRefreshTokenString();

                    // Step 7: Delete OLD refresh token from database
                    // WHY: Ensures old token can't be reused (prevents replay attacks)
                    refreshTokenRepository.delete(oldRefreshToken);

                    // Step 8: Save NEW refresh token to database
                    // WHY: New token is now the only valid refresh token for this session
                    RefreshToken newRefreshToken = RefreshToken.builder()
                            .token(newRefreshTokenString)
                            .user(user)
                            .expiryDate(Instant.now().plusSeconds(jwtService.getRefreshTokenExpirySeconds()))
                            .build();
                    refreshTokenRepository.save(newRefreshToken);

                    // Step 9: Set NEW tokens as HTTP-only cookies
                    // WHY: Browser automatically manages cookies - secure and convenient
                    CookieUtil.addAccessTokenCookie(response, newAccessToken, (int) jwtService.getAccessTokenExpirySeconds());
                    CookieUtil.addRefreshTokenCookie(response, newRefreshTokenString, (int) jwtService.getRefreshTokenExpirySeconds());

                    // Step 10: Return NEW tokens in response body
                    // WHY: Backward compatibility for clients that don't use cookies
                    TokenResponse payload = new TokenResponse(
                            "Bearer",
                            newAccessToken,
                            jwtService.getAccessTokenExpirySeconds(),
                            newRefreshTokenString,  // ← NEW refresh token!
                            roles
                    );

                    return ResponseEntity.ok(ApiResponse.success(200, "Token refreshed", payload));
                })
                .orElseGet(() -> {
                    // Refresh token not found in database - already revoked or never existed
                    CookieUtil.deleteAuthCookies(response);
                    ApiResponse<TokenResponse> body = ApiResponse.error(401, "Invalid refresh token", "INVALID_REFRESH_TOKEN");
                    return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(body);
                });
    }

    /**
     * Logs a user out by revoking a refresh token and clearing cookies.
     */
    @PostMapping("/logout")
    public ResponseEntity<ApiResponse<Void>> logout(
            @Valid @RequestBody(required = false) RefreshTokenRequest req,
            jakarta.servlet.http.HttpServletRequest request,
            HttpServletResponse response
    ) {
        // Try to get refresh token from cookie first, then fallback to request body
        String refreshTokenString = null;
        jakarta.servlet.http.Cookie[] cookies = request.getCookies();
        if (cookies != null) {
            for (jakarta.servlet.http.Cookie cookie : cookies) {
                if ("refreshToken".equals(cookie.getName())) {
                    refreshTokenString = cookie.getValue();
                    break;
                }
            }
        }
        // Fallback to request body if cookie not found
        if (refreshTokenString == null && req != null) {
            refreshTokenString = req.getRefreshToken();
        }

        if (refreshTokenString != null) {
            refreshTokenRepository.findByToken(refreshTokenString)
                    .ifPresent(refreshTokenRepository::delete);
        }

        // Delete auth cookies
        CookieUtil.deleteAuthCookies(response);

        return ResponseEntity.ok(ApiResponse.success(200, "Logged out", null));
    }
}
