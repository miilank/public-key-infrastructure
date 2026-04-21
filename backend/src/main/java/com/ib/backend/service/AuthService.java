package com.ib.backend.service;

import com.ib.backend.dto.auth.RegisterRequestDTO;
import com.ib.backend.dto.user.UserProfileDTO;

public interface AuthService {

    UserProfileDTO register(RegisterRequestDTO request);
    void activate(String activationToken, String decryptedToken);
    String getChallenge(String activationToken);
}
