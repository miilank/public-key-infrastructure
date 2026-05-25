package com.ib.backend.service;


import com.ib.backend.dto.auth.RegisterRequestDTO;

public interface PasswordStrengthService {
    void validatePassword(String password);
    void validateRegistrationPassword(RegisterRequestDTO request);

    }
