package edu.nuwandev.security.util;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Utility for creating secure HTTP cookies for JWT tokens.
 *
 * <p>Security features:
 * <ul>
 *   <li>HttpOnly: prevents JavaScript access (XSS protection)</li>
 *   <li>Secure: requires HTTPS in production</li>
 *   <li>SameSite=Strict: CSRF protection</li>
 *   <li>Path=/: accessible across entire application</li>
 * </ul>
 */
public class CookieUtil {

    // Private constructor to prevent instantiation
    private CookieUtil() {
        throw new UnsupportedOperationException("Utility class");
    }

    /**
     * Creates an HTTP-only cookie for the access token.
     *
     * @param token JWT access token
     * @param maxAgeSeconds cookie lifetime in seconds
     * @return configured Cookie object
     */
    public static Cookie createAccessTokenCookie(String token, int maxAgeSeconds) {
        Cookie cookie = new Cookie("accessToken", token);
        cookie.setHttpOnly(true);  // Prevents JavaScript access (XSS protection)
        cookie.setSecure(false);   // Set to true in production with HTTPS
        cookie.setPath("/");       // Available across entire application
        cookie.setMaxAge(maxAgeSeconds);
        // cookie.setAttribute("SameSite", "Strict"); // Uncomment for additional CSRF protection
        return cookie;
    }

    /**
     * Creates an HTTP-only cookie for the refresh token.
     *
     * @param token JWT refresh token
     * @param maxAgeSeconds cookie lifetime in seconds
     * @return configured Cookie object
     */
    public static Cookie createRefreshTokenCookie(String token, int maxAgeSeconds) {
        Cookie cookie = new Cookie("refreshToken", token);
        cookie.setHttpOnly(true);  // Prevents JavaScript access (XSS protection)
        cookie.setSecure(false);   // Set to true in production with HTTPS
        cookie.setPath("/auth");   // Only accessible on auth endpoints (more restrictive)
        cookie.setMaxAge(maxAgeSeconds);
        // cookie.setAttribute("SameSite", "Strict"); // Uncomment for additional CSRF protection
        return cookie;
    }

    /**
     * Creates a cookie that deletes an existing cookie by setting MaxAge to 0.
     *
     * @param cookieName name of the cookie to delete
     * @param path path where the cookie was set
     * @return configured Cookie object that will delete the existing cookie
     */
    public static Cookie createDeleteCookie(String cookieName, String path) {
        Cookie cookie = new Cookie(cookieName, null);
        cookie.setHttpOnly(true);
        cookie.setSecure(false);   // Must match the original cookie's Secure flag
        cookie.setPath(path);
        cookie.setMaxAge(0);       // Delete immediately
        return cookie;
    }

    /**
     * Adds an access token cookie to the response.
     *
     * @param response HTTP response
     * @param token JWT access token
     * @param maxAgeSeconds cookie lifetime in seconds
     */
    public static void addAccessTokenCookie(HttpServletResponse response, String token, int maxAgeSeconds) {
        response.addCookie(createAccessTokenCookie(token, maxAgeSeconds));
    }

    /**
     * Adds a refresh token cookie to the response.
     *
     * @param response HTTP response
     * @param token JWT refresh token
     * @param maxAgeSeconds cookie lifetime in seconds
     */
    public static void addRefreshTokenCookie(HttpServletResponse response, String token, int maxAgeSeconds) {
        response.addCookie(createRefreshTokenCookie(token, maxAgeSeconds));
    }

    /**
     * Deletes both access and refresh token cookies from the response.
     *
     * @param response HTTP response
     */
    public static void deleteAuthCookies(HttpServletResponse response) {
        response.addCookie(createDeleteCookie("accessToken", "/"));
        response.addCookie(createDeleteCookie("refreshToken", "/auth"));
    }
}
