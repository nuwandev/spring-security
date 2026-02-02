package edu.nuwandev.security.features.auth.model;

/**
 * Authorization roles used as Spring Security authorities.
 *
 * <p>Important convention:
 * <ul>
 *   <li>Authorities are stored with the {@code ROLE_} prefix.</li>
 *   <li>Spring's {@code hasRole("ADMIN")} matches authority {@code ROLE_ADMIN}.</li>
 * </ul>
 */
public enum Role {
    ROLE_ADMIN, ROLE_CUSTOMER
}
