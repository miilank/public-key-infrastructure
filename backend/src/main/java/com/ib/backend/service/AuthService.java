package com.ib.backend.service;

import com.ib.backend.dto.auth.*;
import com.ib.backend.dto.user.UserProfileDTO;

import java.util.Map;

public interface AuthService {

    UserProfileDTO register(RegisterRequestDTO request);
    void activate(String activationToken, String decryptedToken);
    String getChallenge(String activationToken);

    void registerCA(CACreationDTO request);

    void activateCA(CAActivationDTO request);
    LoginResponseDTO login(LoginRequestDTO request);

    UserProfileDTO getCurrentUser(String email);

    String getPasswordchallenge(String email);

    void changePassword(ChangePasswordDTO request);
    RefreshTokenResponseDTO refreshToken(RefreshTokenRequestDTO request);
    void logout(String token);

    TwoFactorSetupResponseDTO setupTwoFactor(String email);
    LoginResponseDTO verifyTwoFactor(TwoFactorVerifyDTO request);
    void enableTwoFactor(String email, String totpCode);
    void disableTwoFactor(String email, String totpCode);
}
