package com.ib.backend.service;


import com.ib.backend.model.User;

public interface EmailService {
    void sendActivationEmail(User user);
}
