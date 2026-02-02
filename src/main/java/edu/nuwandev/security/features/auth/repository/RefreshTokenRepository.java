package edu.nuwandev.security.features.auth.repository;

import edu.nuwandev.security.features.auth.model.RefreshToken;
import edu.nuwandev.security.features.auth.model.User;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

/**
 * Repository for managing refresh tokens in the database.
 *
 * <h3>Why we store refresh tokens in the database:</h3>
 * <ul>
 *   <li><b>Revocation:</b> Can immediately invalidate tokens (logout works)</li>
 *   <li><b>Expiry:</b> Server-side expiry can't be tampered with</li>
 *   <li><b>Rotation:</b> Can detect and prevent token reuse</li>
 *   <li><b>Multi-device:</b> Can manage tokens per device</li>
 *   <li><b>Security:</b> Audit trail of token usage</li>
 * </ul>
 */
public interface RefreshTokenRepository extends JpaRepository<RefreshToken, Long> {

    /**
     * Find refresh token by its token string.
     * Used during refresh and logout operations.
     */
    Optional<RefreshToken> findByToken(String token);

    /**
     * Find refresh token by user.
     * Used to implement single-device login (delete old tokens when logging in).
     *
     * <p><b>Optional:</b> Comment out the deletion in AuthController if you want multi-device support.
     */
    Optional<RefreshToken> findByUser(User user);
}
