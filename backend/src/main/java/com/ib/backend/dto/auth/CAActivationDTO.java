package com.ib.backend.dto.auth;

import jakarta.validation.constraints.AssertFalse;
import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class CAActivationDTO {
    @NotBlank(message = "Activation token is required")
    private String activationToken;

    @NotBlank(message = "Challenge solution is required")
    private String challengeSolution;

    @NotBlank(message = "Password is required")
    @Size(min = 8, message = "Password must be at least 8 characters")
    @Size(max = 128, message = "Password must be shorter than 128 characters")
    private String password;

    @NotBlank(message = "Confirm password is required")
    @Size(min = 8)
    private String confirmPassword;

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
