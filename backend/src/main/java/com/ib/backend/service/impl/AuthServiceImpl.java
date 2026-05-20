package com.ib.backend.service.impl;

import com.ib.backend.dto.auth.*;
import com.ib.backend.dto.user.UserProfileDTO;
import com.ib.backend.model.Organization;
import com.ib.backend.model.RefreshToken;
import com.ib.backend.model.User;
import com.ib.backend.model.enums.UserRole;
import com.ib.backend.repository.OrganizationRepository;
import com.ib.backend.repository.UserRepository;
import com.ib.backend.service.AuthService;
import com.ib.backend.service.EmailService;
import com.ib.backend.service.JwtService;
import com.ib.backend.service.RefreshTokenService;
import com.ib.backend.utils.CryptoUtils;
import jakarta.transaction.Transactional;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.security.PublicKey;
import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class AuthServiceImpl implements AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final EmailService emailService;
    private final OrganizationRepository organizationRepository;
    private final JwtService jwtService;
    private final RefreshTokenService refreshTokenService;

    @Override
    @Transactional
    public UserProfileDTO register(RegisterRequestDTO request) {
        if (!Objects.equals(request.getPassword(), request.getConfirmPassword())) {
            throw new IllegalArgumentException("Passwords do not match.");
        }

        String email = request.getEmail().trim().toLowerCase();

        if (userRepository.existsByEmail(email)) {
            throw new IllegalArgumentException("User with this email already exists.");
        }

        User user = new User();
        user.setEmail(email);
        user.setPassword(passwordEncoder.encode(request.getPassword()));
        user.setFirstName(request.getFirstName());
        user.setLastName(request.getLastName());
        user.setOrganization(request.getOrganization());
        user.setRole(UserRole.USER);
        user.setActivated(false);

        // verification token
        String normalizedKey = request.getPublicKey()
                .replaceAll("-----BEGIN PUBLIC KEY-----", "")
                .replaceAll("-----END PUBLIC KEY-----", "")
                .replaceAll("\\s", "");

        user.setPublicKey(normalizedKey);
        user.setVerificationChallengeSolution(UUID.randomUUID().toString());
        PublicKey key = CryptoUtils.parsePublicKey(user.getPublicKey());

        //activation token generation
        String token = UUID.randomUUID().toString();
        user.setActivationToken(token);
        user.setActivationTokenExpiresAt(LocalDateTime.now().plusHours(24));

        User saved = userRepository.save(user);

        emailService.sendActivationEmail(saved);

        return new UserProfileDTO(saved);
    }

    @Override
    public void activate(String activationToken, String decryptedToken) {
        User user = userRepository.findByActivationToken(activationToken).orElseThrow(() ->
                new ResponseStatusException(HttpStatus.NOT_FOUND, "Invalid activation token"));

        if (user.isActivated()) {
            throw new ResponseStatusException(HttpStatus.GONE, "Account already activated");
        }
        if (user.getActivationTokenExpiresAt().isBefore(LocalDateTime.now())){
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Token expired");
        }

        if(!decryptedToken.equals(user.getVerificationChallengeSolution())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Key verification challenge failed");
        }

        user.setActivated(true);
        user.setActivationToken(null);
        user.setActivationTokenExpiresAt(null);
        userRepository.save(user);
    }

    @Override
    public String getChallenge(String activationToken) {
        User user = userRepository.findByActivationToken(activationToken).orElseThrow(() ->
                new ResponseStatusException(HttpStatus.NOT_FOUND, "Invalid activation token"));

        PublicKey key = CryptoUtils.parsePublicKey(user.getPublicKey());
        return CryptoUtils.encrypt(key, user.getVerificationChallengeSolution());
    }

    @Override
    public void registerCA(CACreationDTO request) {
        String email = request.getEmail().trim().toLowerCase();

        if (userRepository.existsByEmail(email)) {
            throw new IllegalArgumentException("User with this email already exists.");
        }

        organizationRepository.findByName(request.getOrganization()).orElseThrow(
                () -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Organization with given name not found")
        );

        User user = new User();
        user.setEmail(email);
        user.setFirstName(request.getFirstName());
        user.setLastName(request.getLastName());
        user.setOrganization(request.getOrganization());
        user.setRole(UserRole.CA);
        user.setActivated(false);

        // verification token
        String normalizedKey = request.getPublicKey()
                .replaceAll("-----BEGIN PUBLIC KEY-----", "")
                .replaceAll("-----END PUBLIC KEY-----", "")
                .replaceAll("\\s", "");

        user.setPublicKey(normalizedKey);
        user.setVerificationChallengeSolution(UUID.randomUUID().toString());
        PublicKey key = CryptoUtils.parsePublicKey(user.getPublicKey());

        //activation token generation
        String token = UUID.randomUUID().toString();
        user.setActivationToken(token);
        user.setActivationTokenExpiresAt(LocalDateTime.now().plusHours(24));

        User saved = userRepository.save(user);

        emailService.sendActivationEmail(saved);
    }

    @Override
    public void activateCA(CAActivationDTO request) {
        User user = userRepository.findByActivationToken(request.getActivationToken()).orElseThrow(() ->
                new ResponseStatusException(HttpStatus.NOT_FOUND, "Invalid activation token"));

        if (user.isActivated()) {
            throw new ResponseStatusException(HttpStatus.GONE, "Account already activated");
        }
        if (user.getActivationTokenExpiresAt().isBefore(LocalDateTime.now())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Token expired");
        }

        Organization org = organizationRepository.findByName(user.getOrganization()).orElseThrow(
                () -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Error finding given organization. It may have been deleted.")
        );

        if (!request.getChallengeSolution().equals(user.getVerificationChallengeSolution())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Key verification challenge failed");
        }

        user.setActivated(true);
        user.setActivationToken(null);
        user.setActivationTokenExpiresAt(null);

        org.getMembers().add(user);
        user.setPassword(passwordEncoder.encode(request.getPassword()));

        userRepository.save(user);
        organizationRepository.save(org);
    }
    @Override
    public LoginResponseDTO login(LoginRequestDTO request) {
        String email = request.getEmail().trim().toLowerCase();

        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid credentials"));

        if (!user.isActivated()) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Account not activated");
        }

        if (!passwordEncoder.matches(request.getPassword(), user.getPassword())) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid credentials");
        }

        String accessToken = jwtService.generateToken(user);
        String refreshToken = refreshTokenService.createOrReplace(user).getToken();
        return new LoginResponseDTO(accessToken, refreshToken, user.getRole().name());
    }

    @Override
    public RefreshTokenResponseDTO refreshToken(RefreshTokenRequestDTO request) {
        RefreshToken existing = refreshTokenService.verify(request.getRefreshToken());
        User user = existing.getUser();

        String newAccessToken = jwtService.generateToken(user);

        refreshTokenService.deleteByUser(user);
        String newRefreshToken = refreshTokenService.createOrReplace(user).getToken();

        return new RefreshTokenResponseDTO(newAccessToken, newRefreshToken);
    }

    @Override
    public void logout(String token) {
        refreshTokenService.deleteByToken(token);
    }

    @Override
    public UserProfileDTO getCurrentUser(String email) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new ResponseStatusException(
                        HttpStatus.NOT_FOUND, "User not found."));

        return new UserProfileDTO(user);
    }

    @Override
    public String getPasswordchallenge(String email) {
        Optional<User> optionalUser = userRepository.findByEmail(email);

        if (optionalUser.isEmpty()) {
            // Random impossible challenge to prevent email guessing
            byte[] randomBytes = new byte[256];
            new SecureRandom().nextBytes(randomBytes);
            return Base64.getEncoder().encodeToString(randomBytes);
        }

        User user = optionalUser.get();
        if(!user.isActivated()) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "User not activated.");
        }
        String challenge = UUID.randomUUID().toString();
        user.setPasswordChallengeSolution(passwordEncoder.encode(challenge));
        userRepository.save(user);

        PublicKey key = CryptoUtils.parsePublicKey(user.getPublicKey());
        return CryptoUtils.encrypt(key, challenge);
    }

    @Override
    public void changePassword(ChangePasswordDTO request) {
        User user = userRepository.findByEmail(request.getEmail()).orElseThrow(() ->
                new ResponseStatusException(HttpStatus.FORBIDDEN, "Invalid password change request."));

        if(!user.isActivated()) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Invalid password change request.");
        }
        if(user.getPasswordChallengeSolution() == null ||
                !passwordEncoder.matches(request.getSolution(), user.getPasswordChallengeSolution())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Invalid password change request.");
        }

        user.setPassword(passwordEncoder.encode(request.getPassword()));
        user.setPasswordChallengeSolution(null);
        userRepository.save(user);
    }
}
