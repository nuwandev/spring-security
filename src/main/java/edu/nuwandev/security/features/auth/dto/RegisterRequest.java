package edu.nuwandev.security.features.auth.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class RegisterRequest {
    private String username;
    private String password;
    /**
     * Accepts "ADMIN" or "CUSTOMER" (case-insensitive).
     */
    private String role;
}
