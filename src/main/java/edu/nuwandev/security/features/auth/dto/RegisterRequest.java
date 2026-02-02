package edu.nuwandev.security.features.auth.dto;

import edu.nuwandev.security.features.auth.model.Role;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * Request body for {@code POST /auth/register}.
 */
@Data
@NoArgsConstructor
@AllArgsConstructor
public class RegisterRequest {

    @NotBlank(message = "username is required")
    @Size(min = 3, max = 50, message = "username must be between 3 and 50 characters")
    private String username;

    @NotBlank(message = "email is required")
    @Email(message = "email must be a valid email address")
    @Size(max = 254, message = "email is too long")
    private String email;

    @NotBlank(message = "password is required")
    @Size(min = 8, max = 72, message = "password must be between 8 and 72 characters")
    private String password;

    /**
     * Optional role hint.
     *
     * <p>For learning: clients may send "ROLE_ADMIN" or "ROLE_CUSTOMER".
     * In this codebase, ROLE_ADMIN is only granted if {@code security.auth.allow-admin-registration=true}.
     * If not provided or invalid, defaults to ROLE_CUSTOMER.
     */
    private Role role;
}
