package com.ib.backend.service;

import com.ib.backend.dto.auth.CAActivationDTO;
import com.ib.backend.dto.auth.LoginRequestDTO;
import com.ib.backend.dto.auth.LoginResponseDTO;
import com.ib.backend.dto.auth.RegisterRequestDTO;
import com.ib.backend.dto.auth.CACreationDTO;
import com.ib.backend.dto.user.UserProfileDTO;

public interface AuthService {

    UserProfileDTO register(RegisterRequestDTO request);
    void activate(String activationToken, String decryptedToken);
    String getChallenge(String activationToken);

    void registerCA(CACreationDTO request);

    void activateCA(CAActivationDTO request);
    LoginResponseDTO login(LoginRequestDTO request);

    UserProfileDTO getCurrentUser(String email);
}
