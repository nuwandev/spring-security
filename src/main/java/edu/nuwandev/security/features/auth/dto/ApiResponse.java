package edu.nuwandev.security.features.auth.dto;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.time.Instant;

/**
 * Generic JSON envelope returned by all auth endpoints.
 *
 * <p>Why an envelope?
 * <ul>
 *   <li>Makes frontend handling predictable (always has {@code status} and {@code message}).</li>
 *   <li>Allows attaching structured {@code code} + {@code data} without changing the HTTP contract.</li>
 * </ul>
 *
 * <p>Design notes:
 * <ul>
 *   <li>{@code status} mirrors the HTTP status code for convenience.</li>
 *   <li>{@code timestamp} helps debugging when requests are reported.</li>
 * </ul>
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public class ApiResponse<T> {

    private final int status;
    private final String message;
    private final String code;
    private final T data;
    private final Instant timestamp;

    private ApiResponse(int status, String message, String code, T data) {
        this.status = status;
        this.message = message;
        this.code = code;
        this.data = data;
        this.timestamp = Instant.now();
    }

    public static <T> ApiResponse<T> success(int status, String message, T data) {
        return new ApiResponse<>(status, message, null, data);
    }

    public static <T> ApiResponse<T> error(int status, String message, String code) {
        return new ApiResponse<>(status, message, code, null);
    }

    public int getStatus() {
        return status;
    }

    public String getMessage() {
        return message;
    }

    public String getCode() {
        return code;
    }

    public T getData() {
        return data;
    }

    public Instant getTimestamp() {
        return timestamp;
    }
}
