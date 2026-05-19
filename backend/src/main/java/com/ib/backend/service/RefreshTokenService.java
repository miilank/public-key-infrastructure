package com.ib.backend.service;

import com.ib.backend.model.RefreshToken;
import com.ib.backend.model.User;

public interface RefreshTokenService {
    RefreshToken createOrReplace(User user);
    RefreshToken verify(String token);
    void deleteByUser(User user);
    void deleteByToken(String token);
}
