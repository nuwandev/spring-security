package edu.nuwandev.security.features.auth.dto;

import jakarta.validation.constraints.NotBlank;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * Request body for {@code POST /auth/refresh} and {@code POST /auth/logout}.
 *
 * <p>Note: the user request mentions {@code TokenRefreshRequest}; this project already has
 * {@code RefreshTokenRequest}. We keep the existing type to avoid breaking other code.
 */
@Data
@NoArgsConstructor
@AllArgsConstructor
public class RefreshTokenRequest {

    @NotBlank(message = "refreshToken is required")
    private String refreshToken;
}
