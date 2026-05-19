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

    @PostMapping("/refresh")
    public ResponseEntity<RefreshTokenResponseDTO> refresh(@RequestBody RefreshTokenRequestDTO request) {
        return ResponseEntity.ok(authService.refreshToken(request));
    }

    @PostMapping("/logout")
    public ResponseEntity<Void> logout(@RequestBody RefreshTokenRequestDTO request) {
        authService.logout(request.getRefreshToken());
        return ResponseEntity.ok().build();
    }
}



