package edu.nuwandev.security.features.auth.dto;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.util.Set;

/**
 * Response payload returned after a successful registration.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public class RegisterResponse {

    private final Long userId;
    private final String username;
    private final String email;
    private final Set<String> roles;

    public RegisterResponse(Long userId, String username, String email, Set<String> roles) {
        this.userId = userId;
        this.username = username;
        this.email = email;
        this.roles = roles;
    }

    public Long getUserId() {
        return userId;
    }

    public String getUsername() {
        return username;
    }

    public String getEmail() {
        return email;
    }

    public Set<String> getRoles() {
        return roles;
    }
}
