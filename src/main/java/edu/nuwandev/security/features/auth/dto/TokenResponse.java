package edu.nuwandev.security.features.auth.dto;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.util.List;

/**
 * Token payload returned from login/refresh.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public class TokenResponse {

    /**
     * Always "Bearer" for Authorization header usage.
     */
    private final String tokenType;

    private final String accessToken;

    /**
     * Lifetime in seconds (useful for frontends to schedule refresh).
     */
    private final long accessTokenExpiresInSeconds;

    private final String refreshToken;

    /**
     * Optional roles attached for client-side UX (not for authorization decisions).
     */
    private final List<String> roles;

    public TokenResponse(
            String tokenType,
            String accessToken,
            long accessTokenExpiresInSeconds,
            String refreshToken,
            List<String> roles
    ) {
        this.tokenType = tokenType;
        this.accessToken = accessToken;
        this.accessTokenExpiresInSeconds = accessTokenExpiresInSeconds;
        this.refreshToken = refreshToken;
        this.roles = roles;
    }

    public String getTokenType() {
        return tokenType;
    }

    public String getAccessToken() {
        return accessToken;
    }

    public long getAccessTokenExpiresInSeconds() {
        return accessTokenExpiresInSeconds;
    }

    public String getRefreshToken() {
        return refreshToken;
    }

    public List<String> getRoles() {
        return roles;
    }
}
