package com.ib.backend.controller;

import com.ib.backend.dto.auth.ActivationChallengeDTO;
import com.ib.backend.dto.auth.LoginRequestDTO;
import com.ib.backend.dto.auth.LoginResponseDTO;
import com.ib.backend.dto.auth.RegisterRequestDTO;
import com.ib.backend.dto.user.UserProfileDTO;
import com.ib.backend.service.AuthService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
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

    // POST /api/auth/login
    @PostMapping("/login")
    public ResponseEntity<LoginResponseDTO> login(@RequestBody LoginRequestDTO request) {
        return ResponseEntity.ok(authService.login(request));
    }
}



