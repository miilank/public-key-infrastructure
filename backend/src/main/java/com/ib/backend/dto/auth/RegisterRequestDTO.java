package com.ib.backend.dto.auth;

import jakarta.validation.constraints.*;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.security.PublicKey;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class RegisterRequestDTO {
    @NotBlank(message = "Email is required")
    @Email(message = "Invalid email format")
    private String email;

    @NotBlank(message = "Password is required")
    @Size(min = 15, message = "Password must be at least 8 characters")
    @Size(max = 128, message = "Password must be shorter than 128 characters")
    private String password;

    @NotBlank(message = "Confirm password is required")
    @Size(min = 15)
    private String confirmPassword;

    @NotBlank(message = "First name is required")
    @Size(min = 2, max = 50)
    private String firstName;

    @NotBlank(message = "Last name is required")
    @Size(min = 2, max = 50)
    private String lastName;

    @NotBlank(message = "Organization is required")
    private String organization;

    @NotBlank(message = "Public key is required")
    private String publicKey;

    @AssertTrue(message = "Passwords do not match")
    public boolean isPasswordMatching() {
        return password.equals(confirmPassword);
    }

    @AssertFalse(message = "Password was found in a data breach")
    public boolean isPasswordPwned() {
        // TODO
        return false;
    }
}