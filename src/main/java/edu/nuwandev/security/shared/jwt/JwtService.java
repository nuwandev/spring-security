package edu.nuwandev.security.shared.jwt;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.io.Encoders;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.security.Key;
import java.time.Instant;
import java.util.Date;
import java.util.List;

/**
 * JWT utility service.
 *
 * <p>Responsibilities:
 * <ul>
 *   <li>Builds signed JWT access tokens (short-lived) with username + roles.</li>
 *   <li>Builds signed JWT refresh token strings (longer-lived, stored server-side).</li>
 *   <li>Parses and validates signed JWTs.</li>
 * </ul>
 *
 * <p>This service is used by:
 * <ul>
 *   <li>{@link JwtAuthenticationFilter} to parse access tokens and authenticate requests.</li>
 *   <li>Auth endpoints to issue access/refresh token strings.</li>
 * </ul>
 */
@Service
public class JwtService {

    /**
     * Symmetric signing key (HMAC). Loaded from {@code security.jwt.secret-base64}.
     */
    private final Key key;

    /**
     * Access-token lifetime in minutes.
     */
    private final long accessTokenExpiryMinutes;

    /**
     * Refresh-token lifetime in days.
     */
    private final long refreshTokenExpiryDays;

    /**
     * Creates a new service instance.
     *
     * <p>The secret must be Base64-encoded bytes suitable for HS256.
     * If the environment variable/property is missing or invalid, application startup will fail.
     */
    public JwtService(
            @Value("${security.jwt.secret-base64}") String base64Secret,
            @Value("${security.jwt.access-token-expiry-minutes}") long accessTokenExpiryMinutes,
            @Value("${security.jwt.refresh-token-expiry-days}") long refreshTokenExpiryDays
    ) {
        byte[] keyBytes = Decoders.BASE64.decode(base64Secret);
        this.key = Keys.hmacShaKeyFor(keyBytes);
        this.accessTokenExpiryMinutes = accessTokenExpiryMinutes;
        this.refreshTokenExpiryDays = refreshTokenExpiryDays;
    }

    /**
     * Dev helper: generates a Base64-encoded HS256 secret.
     *
     * <p>Not used automatically by the application. Intended for local development.
     */
    public static String generateBase64SecretForDev() {
        byte[] keyBytes = Keys.secretKeyFor(io.jsonwebtoken.SignatureAlgorithm.HS256).getEncoded();
        return Encoders.BASE64.encode(keyBytes);
    }

    /**
     * Generates a signed access token.
     *
     * <p>Used during login/refresh flows. The resulting token is intended to be sent in the
     * {@code Authorization: Bearer <token>} header.
     */
    public String generateAccessToken(String username, List<String> roles) {
        Instant now = Instant.now();
        Instant exp = now.plusSeconds(accessTokenExpiryMinutes * 60);
        return Jwts.builder().subject(username)
                .claim("roles", roles)
                .issuedAt(Date.from(now))
                .expiration(Date.from(exp))
                .signWith(key)
                .compact();
    }

    /**
     * Parses JWT claims and verifies the signature.
     *
     * <p>This method is called from the authentication filter for every request with a bearer token.
     * It will throw if the token is malformed, unsigned, incorrectly signed, or otherwise invalid.
     */
    public Claims parseClaims(String token) {
        return Jwts.parser()
                .verifyWith((SecretKey) key)
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    /**
     * Validates signature, subject matches the expected username, and token is not expired.
     *
     * <p>In this project, the filter calls this after loading {@code UserDetails} to confirm the token
     * belongs to the resolved principal.
     */
    public boolean isTokenValid(String token, String username) {
        try {
            Claims claims = parseClaims(token);
            String sub = claims.getSubject();
            return sub != null && sub.equals(username) && claims.getExpiration().after(new Date());
        } catch (Exception ex) {
            return false;
        }
    }

    /**
     * Returns refresh-token lifetime in seconds.
     *
     * <p>Used when persisting refresh-token expiry in the database.
     */
    public long getRefreshTokenExpirySeconds() {
        return refreshTokenExpiryDays * 24L * 3600L;
    }

    /**
     * Creates a signed refresh token string.
     *
     * <p>Important: this project stores refresh tokens server-side in a database and looks them up by exact string.
     * The refresh token being a JWT is therefore mostly an implementation detail; the DB record is the authority.
     */
    public String createRefreshTokenString() {
        Instant now = Instant.now();
        Instant exp = now.plusSeconds(getRefreshTokenExpirySeconds());
        return Jwts.builder()
                .subject("refresh")
                .issuedAt(Date.from(now))
                .expiration(Date.from(exp))
                .signWith(key)
                .compact();
    }

    /**
     * Returns access-token lifetime in seconds.
     *
     * <p>Useful for clients that want to display token expiry or schedule refresh.
     */
    public long getAccessTokenExpirySeconds() {
        return accessTokenExpiryMinutes * 60L;
    }
}
