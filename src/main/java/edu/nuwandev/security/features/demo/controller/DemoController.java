package edu.nuwandev.security.features.demo.controller;

import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api")
public class DemoController {

    @GetMapping("/public")
    public ResponseEntity<Map<String, String>> pub() {
        return ResponseEntity.ok(Map.of("message", "public"));
    }

    @GetMapping("/private")
    public ResponseEntity<Map<String, String>> priv(Authentication authentication) {
        return ResponseEntity.ok(Map.of(
                "message", "auth required",
                "user", authentication.getName(),
                "authorities", authentication.getAuthorities().toString()
        ));
    }

    // This matches your SecurityConfig rule: POST /api/orders is public
    @PostMapping("/orders")
    public ResponseEntity<Map<String, String>> createOrder() {
        return ResponseEntity.ok(Map.of("message", "order created (open to public)"));
    }

    @GetMapping("/admin/only")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<Map<String, String>> adminOnly(Authentication authentication) {
        return ResponseEntity.ok(Map.of(
                "message", "admin",
                "user", authentication.getName()
        ));
    }
}
