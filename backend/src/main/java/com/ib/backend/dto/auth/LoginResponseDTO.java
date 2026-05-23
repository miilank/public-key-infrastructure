package com.ib.backend.dto.auth;

import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@NoArgsConstructor
public class LoginResponseDTO {
    private String accessToken;
    private String refreshToken;
    private String userRole;
    private boolean requiresTwoFactor;
    private String pendingToken;

    // Konstruktor za normalan login (bez 2FA)
    public LoginResponseDTO(String accessToken, String refreshToken, String userRole) {
        this.accessToken = accessToken;
        this.refreshToken = refreshToken;
        this.userRole = userRole;
        this.requiresTwoFactor = false;
    }

    // Konstruktor za 2FA login
    public LoginResponseDTO(String pendingToken) {
        this.requiresTwoFactor = true;
        this.pendingToken = pendingToken;
    }
}