package com.ib.backend.controller;

import com.ib.backend.dto.auth.*;
import com.ib.backend.dto.user.UserProfileDTO;
import com.ib.backend.service.AuthService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
public class AuthController {

    private final AuthService authService;

    // POST /api/auth/register
    @PostMapping("/register")
    public ResponseEntity<UserProfileDTO> register(@Valid @RequestBody RegisterRequestDTO request)
    {
        UserProfileDTO createdUser = authService.register(request);
        return ResponseEntity.ok(createdUser);
    }

    // POST /api/auth/activate
    @PostMapping("/activate")
    public ResponseEntity<Void> activateAccount(@Valid @RequestBody ActivationChallengeDTO request) {
        authService.activate(request.getActivationToken(), request.getChallengeSolution());
        return ResponseEntity.ok().build();
    }

    // GET /api/auth/challenge
    @GetMapping("/challenge")
    public ResponseEntity<Map<String, String>> getChallenge(@RequestParam String token) {
        Map<String, String> response = new HashMap<>();
        response.put("challenge", authService.getChallenge(token));
        return ResponseEntity.ok(response);
    }

    @PostMapping("/register-ca")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<Void> registerCA(@Valid @RequestBody CACreationDTO request) {
        authService.registerCA(request);
        return ResponseEntity.ok().build();
    }

    @PostMapping("/activate-ca")
    public ResponseEntity<Void> activateCA(@Valid @RequestBody CAActivationDTO request) {
        authService.activateCA(request);
        return ResponseEntity.ok().build();

    }
    // POST /api/auth/login
    @PostMapping("/login")
    public ResponseEntity<LoginResponseDTO> login(@RequestBody LoginRequestDTO request) {
        return ResponseEntity.ok(authService.login(request));
    }

    @GetMapping("/me")
    @PreAuthorize("isAuthenticated()")
    public ResponseEntity<UserProfileDTO> getCurrentUser(Authentication auth) {
        return ResponseEntity.ok(authService.getCurrentUser(auth.getName()));
    }

    // GET /api/auth/password-challenge
    @GetMapping("password-challenge")
    public ResponseEntity<Map<String, String>> getPasswordChallenge(@RequestParam String email) {
        Map<String, String> response = new HashMap<>();
        response.put("challenge", authService.getPasswordchallenge(email));
        return ResponseEntity.ok(response);
    }

    // PUT /api/auth/change-password
    @PostMapping("change-password")
    public ResponseEntity<Void> changePassword(@Valid @RequestBody ChangePasswordDTO request) {
        authService.changePassword(request);
        return ResponseEntity.ok().build();
    }

    @PostMapping("/refresh")
    public ResponseEntity<RefreshTokenResponseDTO> refresh(@RequestBody RefreshTokenRequestDTO request) {
        return ResponseEntity.ok(authService.refreshToken(request));
    }

    @PostMapping("/logout")
    public ResponseEntity<Void> logout(@RequestBody RefreshTokenRequestDTO request) {
        authService.logout(request.getRefreshToken());
        return ResponseEntity.ok().build();
    }

    @PostMapping("/2fa/setup")
    @PreAuthorize("isAuthenticated()")
    public ResponseEntity<TwoFactorSetupResponseDTO> setupTwoFactor(Authentication auth) {
        return ResponseEntity.ok(authService.setupTwoFactor(auth.getName()));
    }

    @PostMapping("/2fa/enable")
    @PreAuthorize("isAuthenticated()")
    public ResponseEntity<Void> enableTwoFactor(Authentication auth, @RequestBody TwoFactorEnableDTO request) {
        authService.enableTwoFactor(auth.getName(), request.getTotpCode());
        return ResponseEntity.ok().build();
    }

    @PostMapping("/2fa/disable")
    @PreAuthorize("isAuthenticated()")
    public ResponseEntity<Void> disableTwoFactor(Authentication auth, @RequestBody TwoFactorEnableDTO request) {
        authService.disableTwoFactor(auth.getName(), request.getTotpCode());
        return ResponseEntity.ok().build();
    }

    @PostMapping("/2fa/verify")
    public ResponseEntity<LoginResponseDTO> verifyTwoFactor(@RequestBody TwoFactorVerifyDTO request) {
        return ResponseEntity.ok(authService.verifyTwoFactor(request));
    }
}



