package edu.nuwandev.security.features.demo.controller;

import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * Minimal endpoints used to validate and demonstrate security rules.
 *
 * <p>This controller is intentionally simple and exists for learning:
 * <ul>
 *   <li>"Public" endpoints show {@code permitAll} behavior.</li>
 *   <li>"Private" endpoints show authentication requirements.</li>
 *   <li>Admin endpoint demonstrates method-level security via {@link PreAuthorize}.</li>
 * </ul>
 */
@RestController
@RequestMapping("/api")
public class DemoController {

    /**
     * Public endpoint (no authentication required).
     */
    @GetMapping("/public")
    public ResponseEntity<Map<String, String>> pub() {
        return ResponseEntity.ok(Map.of("message", "public"));
    }

    /**
     * Authenticated endpoint.
     *
     * <p>If the caller is not authenticated, Spring Security will block the request before reaching this method.
     */
    @GetMapping("/private")
    public ResponseEntity<Map<String, String>> priv(Authentication authentication) {
        return ResponseEntity.ok(Map.of(
                "message", "auth required",
                "user", authentication.getName(),
                "authorities", authentication.getAuthorities().toString()
        ));
    }

    /**
     * Public endpoint by explicit request-matcher rule in {@code SecurityConfig}.
     */
    @PostMapping("/orders")
    public ResponseEntity<Map<String, String>> createOrder() {
        return ResponseEntity.ok(Map.of("message", "order created (open to public)"));
    }

    /**
     * Method-secured endpoint.
     *
     * <p>Requires {@code ROLE_ADMIN} authority (matched via {@code hasRole('ADMIN')}).
     */
    @GetMapping("/admin/only")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<Map<String, String>> adminOnly(Authentication authentication) {
        return ResponseEntity.ok(Map.of(
                "message", "admin",
                "user", authentication.getName()
        ));
    }
}
