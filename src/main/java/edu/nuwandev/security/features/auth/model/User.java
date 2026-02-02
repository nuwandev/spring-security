package edu.nuwandev.security.features.auth.model;

import jakarta.persistence.*;
import lombok.*;

import java.util.Set;

/**
 * Application user persisted in the database.
 *
 * <p>Security relevance:
 * <ul>
 *   <li>{@code password} stores the BCrypt hash (never a plaintext password).</li>
 *   <li>{@code roles} drive authorization through Spring Security authorities (e.g. {@code ROLE_ADMIN}).</li>
 * </ul>
 */
@Entity
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
@Table(name = "users")
public class User {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /**
     * Unique username used as the principal identifier for login and JWT {@code sub} claim.
     */
    @Column(unique = true, nullable = false)
    private String username;

    /**
     * Unique email.
     *
     * <p>Used during registration to prevent account confusion and is helpful for real-world apps.
     */
    @Column(unique = true, nullable = false)
    private String email;

    /**
     * Password hash (BCrypt).
     */
    @Column(nullable = false)
    private String password;

    /**
     * Role authorities granted to this user.
     *
     * <p>Values are stored as enum names (e.g. {@code ROLE_ADMIN}) and mapped to {@code GrantedAuthority}.
     */
    @ElementCollection(fetch = FetchType.EAGER)
    @CollectionTable(name = "user_roles", joinColumns = @JoinColumn(name = "user_id"))
    @Enumerated(EnumType.STRING)
    private Set<Role> roles;
}
