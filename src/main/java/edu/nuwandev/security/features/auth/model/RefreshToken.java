package edu.nuwandev.security.features.auth.model;

import jakarta.persistence.*;
import lombok.*;

import java.time.Instant;

/**
 * Server-side persisted refresh token.
 *
 * <p>Where it fits:
 * <ul>
 *   <li>Created during login.</li>
 *   <li>Looked up during refresh.</li>
 *   <li>Deleted during logout or when expired.</li>
 * </ul>
 *
 * <p>Security relevance:
 * <ul>
 *   <li>Storing refresh tokens allows revocation (logout) and limits long-term token abuse.</li>
 * </ul>
 */
@Entity
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class RefreshToken {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /**
     * The refresh token string presented by clients (unique).
     */
    @Column(nullable = false, unique = true, length = 200)
    private String token;

    /**
     * User this refresh token belongs to.
     */
    @ManyToOne(fetch = FetchType.LAZY)
    private User user;

    /**
     * Absolute expiration timestamp for this refresh token record.
     */
    private Instant expiryDate;
}
