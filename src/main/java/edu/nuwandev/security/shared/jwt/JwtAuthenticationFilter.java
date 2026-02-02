package edu.nuwandev.security.shared.jwt;

import io.jsonwebtoken.Claims;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.jspecify.annotations.NonNull;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Stateless authentication filter that processes {@code Authorization: Bearer <jwt>} headers.
 *
 * <p>Where it fits:
 * <ul>
 *   <li>Registered in {@code SecurityConfig} before {@code UsernamePasswordAuthenticationFilter}.</li>
 *   <li>Runs once per request and, if a valid JWT is found, populates Spring Security's {@code SecurityContext}.</li>
 * </ul>
 *
 * <p>This filter does not block requests on invalid/missing tokens; it simply leaves the request unauthenticated.
 * Authorization then happens later based on configured rules.
 */
@Component
@RequiredArgsConstructor
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private final JwtService jwtService;

    /**
     * Used to resolve the user backing the JWT subject.
     *
     * <p>The final authorities applied to the request come from {@code UserDetails}, not directly from JWT claims.
     */
    private final UserDetailsService userDetailsService;

    /**
     * Attempts to authenticate the request using a bearer token.
     *
     * <p>Side effect: may set {@link SecurityContextHolder#getContext()} authentication.
     */
    @Override
    protected void doFilterInternal(
            HttpServletRequest req,
            @NonNull HttpServletResponse res,
            @NonNull FilterChain chain
    ) throws ServletException, IOException {
        final String authHeader = req.getHeader("Authorization");
        String token = null;
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            token = authHeader.substring(7);
        }

        // Only attempt authentication if a token exists and the request has not already been authenticated.
        if (token != null && SecurityContextHolder.getContext().getAuthentication() == null) {
            try {
                Claims claims = jwtService.parseClaims(token);
                String username = claims.getSubject();
                if (username != null) {
                    UserDetails userDetails = userDetailsService.loadUserByUsername(username);
                    if (jwtService.isTokenValid(token, userDetails.getUsername())) {
                        UsernamePasswordAuthenticationToken auth = new UsernamePasswordAuthenticationToken(
                                userDetails, null, userDetails.getAuthorities());
                        SecurityContextHolder.getContext().setAuthentication(auth);
                    }
                }
            } catch (Exception ex) {
                // Invalid token: leave request unauthenticated and continue the filter chain.
            }
        }
        chain.doFilter(req, res);
    }

    /**
     * Skips filtering for endpoints that are intentionally public and/or used for tooling.
     *
     * <p>This avoids unnecessary JWT parsing for Swagger assets and auth endpoints.
     */
    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI();
        return path.startsWith("/auth/")
                || path.startsWith("/swagger-ui")
                || path.startsWith("/v3/api-docs");
    }
}
