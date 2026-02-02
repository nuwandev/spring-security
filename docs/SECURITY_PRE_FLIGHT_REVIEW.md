# SECURITY_PRE_FLIGHT_REVIEW

Date: 2026-02-02

Scope: **Full repository scan** of `D:\CoreX\Programming\Spring-Boot\security` with focus on Spring Security + JWT.

This review is intentionally strict and only describes what exists in the repo right now.

---

## 1. Project Structure Overview

### Root layout (high level)

- `pom.xml` — Maven build (Spring Boot 4.0.2, Java 21)
- `src/main/java/edu/nuwandev/security` — application source
- `src/main/resources/application.yml` — runtime config
- `src/test/java` — **does not exist** (no automated tests)
- `target/` — build output (should not be committed)
- `.env` — present (risk: may contain secrets; content not reviewed here)

### Key packages and their purpose

- `edu.nuwandev.security`
    - `SecurityApplication` — Spring Boot entry point

- `edu.nuwandev.security.shared`
    - `shared/config`
        - `SecurityConfig` — **main security filter chain + endpoint authorization**
        - `SecurityBeansConfig` — `PasswordEncoder` + `AuthenticationManager` beans
    - `shared/jwt`
        - `JwtService` — token creation + parsing
        - `JwtAuthenticationFilter` — reads `Authorization: Bearer <token>` and populates SecurityContext

- `edu.nuwandev.security.features`
    - `features/auth`
        - `controller/AuthController` — register/login/refresh/logout endpoints
        - `dto/*` — request/response DTOs
        - `model/*` — JPA entities `User`, `RefreshToken` and enum `Role`
        - `repository/*` — Spring Data JPA repositories
        - `service/AppUserDetailsService` — `UserDetailsService` adapter around DB user

    - `features/demo`
        - `controller/DemoController` — minimal endpoints for learning/testing access control (`/api/public`,
          `/api/private`, `/api/orders`, `/api/admin/only`)

- `edu.nuwandev.security.util`
    - `KeyGen` — prints a Base64 HMAC secret key to stdout (dev helper)

### Convention check

- **Mostly follows Spring Boot conventions**: `@SpringBootApplication` at root package `edu.nuwandev.security` so
  component-scan will find subpackages.
- **Architecture style**: feature-first (`features/*`) plus shared cross-cutting (`shared/*`) is a valid approach.
- Some naming is non-standard but acceptable for learning:
    - `shared` is not a Spring “standard” name, but it’s clear.

---

## 2. Security Architecture Assessment

### Authentication flow (as implemented)

**Login (`POST /auth/login`)**

- Uses Spring `AuthenticationManager` with `UsernamePasswordAuthenticationToken(username, password)`.
- On success:
    - Generates **access token** via `JwtService.generateAccessToken(username, roles)`.
    - Generates **refresh token** via `JwtService.createRefreshTokenString()`.
    - Persists refresh token in DB (`RefreshToken` entity) with expiry.
    - Returns `{accessToken, refreshToken}`.

**JWT request authentication (non-auth endpoints)**

- `JwtAuthenticationFilter`:
    - Reads `Authorization` header.
    - Parses JWT claims via `JwtService.parseClaims()`.
    - Uses `UserDetailsService.loadUserByUsername(subject)` to load DB-backed user.
    - If token is valid, sets `SecurityContextHolder` authentication.

**Refresh (`POST /auth/refresh`)**

- Looks up refresh token **server-side** by exact token string.
- Rejects missing/expired refresh tokens.
- When valid:
    - Uses the refresh token’s **User entity** to issue a new access token.
    - Returns `{newAccessToken, sameRefreshToken}`.

**Logout (`POST /auth/logout`)**

- Deletes refresh token record by exact token string.
- Access token remains valid until it expires (expected for stateless JWT).

**Register (`POST /auth/register`)**

- Creates new DB user with BCrypt password.
- Role selection:
    - Accepts `role` field as `Role` enum type (`ROLE_ADMIN` or `ROLE_CUSTOMER`)
    - If request role is `ROLE_ADMIN` → assigns `ROLE_ADMIN` (only if `security.auth.allow-admin-registration=true`)
    - Otherwise → assigns `ROLE_CUSTOMER` (default)
    - Config property `security.auth.allow-admin-registration` controls admin registration (default: false for security)

### Authorization strategy

- Role model: enum values include `ROLE_ADMIN` and `ROLE_CUSTOMER`.
- Access rules are split between:
    - **Request matcher rules** in `SecurityConfig`
    - **Method security** via `@EnableMethodSecurity` + `@PreAuthorize` on demo endpoint

---

## 3. Configuration Validation

### `application.yml`

DB:

- `spring.datasource.url`: `jdbc:postgresql://localhost:5432/jwt_security`
- `spring.datasource.username`: `${DB_USERNAME}`
- `spring.datasource.password`: `${DB_PASSWORD}`
- `spring.jpa.hibernate.ddl-auto: create-drop`

JWT:

- `security.jwt.secret-base64: ${JWT_SECRET}`
- `security.jwt.access-token-expiry-minutes: 15`
- `security.jwt.refresh-token-expiry-days: 7`

#### Flags

- **BLOCKER for running locally without env vars**: `DB_USERNAME`, `DB_PASSWORD`, `JWT_SECRET` must exist or the app
  will fail during startup.
- **High-risk default**: `ddl-auto: create-drop` will destroy schema on shutdown. Acceptable for local learning only,
  dangerous if deployed anywhere.
- Secret management:
    - Secrets are externalized via environment variables (good), but there is no fallback.
    - `.env` exists in repo root—this is a potential secret leak vector (content not reviewed).

---

## 4. Component Integrity Check

### JwtService (`shared/jwt/JwtService`)

- Exists: ✅
- Wired: ✅ (`@Service`, injected into filter + controller)
- Completeness:
    - Generates access token with subject + roles claim.
    - Generates refresh token as a signed JWT with subject `"refresh"`.
    - Parses and validates signed JWTs.
- Concerns:
    - `generateBase64SecretForDev()` exists but is redundant with `util/KeyGen`.
    - Refresh token is also a JWT, but no refresh-token parsing/verification is performed on refresh; system relies only
      on DB lookup (which is acceptable because DB is authoritative).

### JwtAuthenticationFilter (`shared/jwt/JwtAuthenticationFilter`)

- Exists: ✅
- Wired: ✅ injected into `SecurityConfig` and registered in filter chain.
- Completeness:
    - Extracts Bearer token.
    - Non-blocking behavior on invalid token: silently ignores and continues chain.
- Skip rules:
    - Skips filtering for `/auth/**`, `/swagger-ui/**`, `/v3/api-docs/**`.
- Concerns:
    - Silent failure is common for JWT filters but can make debugging harder.

### SecurityConfig (`shared/config/SecurityConfig`)

- Exists: ✅
- Wired: ✅ provides `SecurityFilterChain` bean.
- Key security settings:
    - CSRF disabled.
    - Stateless session management.
    - Adds JWT filter **before** `UsernamePasswordAuthenticationFilter` ✅ correct.
    - `@EnableMethodSecurity` enabled.
- Endpoint authorization rules (as implemented):
    - `/auth/**`: permitAll
    - Swagger: permitAll (`/swagger-ui/**`, `/swagger-ui.html`, `/v3/api-docs/**`)
    - `POST /api/orders`: permitAll
    - `POST|PUT|DELETE /api/**`: requires `hasRole("ADMIN")`
    - Everything else: authenticated
- Error behavior:
    - Custom JSON responses for 401/403 are configured.

### SecurityBeansConfig (`shared/config/SecurityBeansConfig`)

- Exists: ✅
- Wired: ✅ provides required bean definitions.
- BCrypt for password hashing: ✅

### UserDetailsService (`features/auth/service/AppUserDetailsService`)

- Exists: ✅
- Wired: ✅ `@Service` implements `UserDetailsService` so Spring Security can use it.
- Behavior:
    - Loads user from DB by username.
    - Maps `Role` enum values to `SimpleGrantedAuthority(role.name())`.
- Important:
    - Because roles are stored as `ROLE_ADMIN`, `ROLE_CUSTOMER`, using `hasRole("ADMIN")` works (Spring auto-prefixes
      `ROLE_`). ✅

### AuthController (`features/auth/controller/AuthController`)

- Exists: ✅
- Wired: ✅ `@RestController`, matched by `/auth/**` permit rule.
- Completeness:
    - register/login/refresh/logout endpoints exist.
    - Returns tokens on login.
- Concerns:
    - `login` uses `userRepository.findByUsername(...).orElseThrow()` which will throw `NoSuchElementException` if DB
      user is missing after successful authentication.
        - That scenario *should not happen* if authentication is backed by the same repository, but it is still a sharp
          edge.
    - Some error responses are plain strings, not structured JSON.

### Entities

**User (`features/auth/model/User`)**

- Exists: ✅
- JPA mapping:
    - `@Entity`, `@Table(name = "users")`
    - Roles stored via `@ElementCollection` EAGER in `user_roles` table.
- Concerns:
    - EAGER roles is typical for auth but can become heavy if roles grow.

**RefreshToken (`features/auth/model/RefreshToken`)**

- Exists: ✅
- JPA mapping:
    - `@ManyToOne(fetch = LAZY)` to `User`.
- Concerns:
    - Controller uses `rt.getUser()` during refresh. With LAZY loading, this relies on OpenEntityManagerInView or active
      persistence context.
        - In default Spring Boot web apps, this typically works, but it is a frequent source of
          `LazyInitializationException` depending on settings.

---

## 5. Filter Chain & Order Verification

- JWT filter registered: ✅ via `.addFilterBefore(jwtAuthFilter, UsernamePasswordAuthenticationFilter.class)`
- Filter order: ✅ correct (JWT runs before username/password filter)
- Likely causes of 401/403 issues in this repo:
    - Missing env vars (`JWT_SECRET`, DB credentials) → app won’t start or JWT parsing fails.
    - JWT secret not Base64 or wrong length for HS256 → jjwt will throw on key creation.
    - Using endpoints that are matched by `POST|PUT|DELETE /api/**` without ADMIN role.
    - Using access token without `Bearer ` prefix.

---

## 6. Risk & Smell Detection

### Security smells

- **Role escalation risk**: Register endpoint allows choosing `ADMIN` by request payload.
    - This is okay for demos, not okay for real apps.
- Refresh token design stores refresh tokens server-side (good), but:
    - refresh token itself is a JWT and is not validated cryptographically during refresh; DB lookup is used instead.
    - This is not inherently broken, but it makes the refresh token JWT aspect mostly redundant.
- Error handling is mixed:
    - Some endpoints return plain strings.
    - Security layer returns JSON for 401/403.

### Architectural smells

- No tests (acceptable for a demo repo, but reduces confidence).
- DB dependency is mandatory (no in-memory fallback). That’s fine if documented.

### Maintainability / scalability concerns

- Entities + security logic mixed in controllers (AuthController directly handles persistence + token issuance).
    - For a learning project this is okay.
    - For a scalable codebase this tends to get refactored into services.
- `ddl-auto: create-drop` makes data non-persistent across restarts; fine for learning.

---

## 7. Readiness Verdict

### Is the current security design correct?

- **JWT access token authentication:** ✅ Correct and functional (filter + UserDetailsService + SecurityContext).
- **Authorization strategy:** ✅ Functional (request matchers + method security).
- **Refresh token strategy:** ✅ Functional (server-side storage + expiry + revocation).

### Status

- **Overall:** ✅ *Correct for a learning/demo project*, with notable caveats.

### MUST fix before calling it a learning reference

- **Document/flag required env vars**: `DB_USERNAME`, `DB_PASSWORD`, `JWT_SECRET` are mandatory.
    - Without these, contributors will experience startup failure.
- **Explicitly warn that register allows ADMIN selection** (intentional demo behavior).

### Acceptable to leave as-is (for learning)

- Using `create-drop` schema.
- Controller-centric auth logic.
- Plain-string error bodies in controller endpoints.

---

End of report.
