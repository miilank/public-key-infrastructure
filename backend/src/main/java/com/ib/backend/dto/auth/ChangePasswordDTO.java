package com.ib.backend.dto.auth;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.AllArgsConstructor;
import lombok.Data;

@Data @AllArgsConstructor
public class ChangePasswordDTO {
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

    @NotBlank(message = "Challenge solution is required")
    private String solution;

    @AssertTrue(message = "Passwords do not match")
    public boolean isPasswordMatching() {
        return password.equals(confirmPassword);
    }
}
