package com.ib.backend.dto.auth;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class ActivationChallengeDTO {
    @NotBlank(message = "Activation token is required")
    private String activationToken;

    @NotBlank(message = "Challenge solution is required")
    private String challengeSolution;
}
