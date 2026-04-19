package com.ib.backend.service;

import com.ib.backend.model.User;

public interface JwtService {
    String generateToken(User user);
    String extractEmail(String token);
    Integer extractUserId(String token);
    boolean isTokenValid(String token);
}
