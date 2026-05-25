package com.ib.backend.service.impl;

import com.ib.backend.dto.auth.*;
import com.ib.backend.dto.user.UserProfileDTO;
import com.ib.backend.model.Organization;
import com.ib.backend.model.RefreshToken;
import com.ib.backend.model.User;
import com.ib.backend.model.enums.UserRole;
import com.ib.backend.repository.OrganizationRepository;
import com.ib.backend.repository.UserRepository;
import com.ib.backend.service.*;
import com.ib.backend.utils.CryptoUtils;
import dev.samstevens.totp.code.*;
import dev.samstevens.totp.exceptions.QrGenerationException;
import dev.samstevens.totp.qr.QrData;
import dev.samstevens.totp.qr.QrGenerator;
import dev.samstevens.totp.qr.ZxingPngQrGenerator;
import dev.samstevens.totp.secret.DefaultSecretGenerator;
import dev.samstevens.totp.secret.SecretGenerator;
import dev.samstevens.totp.time.SystemTimeProvider;
import dev.samstevens.totp.time.TimeProvider;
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
    private final PasswordStrengthService passwordStrengthService;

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
        passwordStrengthService.validatePassword(request.getPassword());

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

        passwordStrengthService.validatePassword(request.getPassword());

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

        // Ako je 2FA ukljucen, ne vracamo tokene odmah
        if (user.isTwoFactorEnabled()) {
            String pendingToken = UUID.randomUUID().toString();
            user.setPendingTwoFactorToken(pendingToken);
            user.setPendingTwoFactorTokenExpiresAt(LocalDateTime.now().plusMinutes(5));
            userRepository.save(user);
            return new LoginResponseDTO(pendingToken);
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

        passwordStrengthService.validatePassword(request.getPassword());

        user.setPassword(passwordEncoder.encode(request.getPassword()));
        user.setPasswordChallengeSolution(null);
        userRepository.save(user);
    }

    @Override
    public TwoFactorSetupResponseDTO setupTwoFactor(String email) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "User not found"));

        if (user.isTwoFactorEnabled()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "2FA is already enabled");
        }

        SecretGenerator secretGenerator = new DefaultSecretGenerator();
        String secret = secretGenerator.generate();
        user.setTotpSecret(secret);
        userRepository.save(user);

        QrData qrData = new QrData.Builder()
                .label(user.getEmail())
                .secret(secret)
                .issuer("PKI App")
                .algorithm(HashingAlgorithm.SHA1)
                .digits(6)
                .period(30)
                .build();

        try {
            QrGenerator qrGenerator = new ZxingPngQrGenerator();
            byte[] imageData = qrGenerator.generate(qrData);
            String mimeType = qrGenerator.getImageMimeType();
            String qrCodeUrl = "data:" + mimeType + ";base64," + Base64.getEncoder().encodeToString(imageData);
            return new TwoFactorSetupResponseDTO(secret, qrCodeUrl);
        } catch (QrGenerationException e) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Failed to generate QR code");
        }
    }

    @Override
    public void enableTwoFactor(String email, String totpCode) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "User not found"));

        if (user.getTotpSecret() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "2FA setup not initiated");
        }

        if (!verifyTotpCode(user, totpCode)) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid TOTP code");
        }

        user.setTwoFactorEnabled(true);
        userRepository.save(user);
    }

    @Override
    public void disableTwoFactor(String email, String totpCode) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "User not found"));

        if (!user.isTwoFactorEnabled()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "2FA is not enabled");
        }

        if (!verifyTotpCode(user, totpCode)) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid TOTP code");
        }

        user.setTwoFactorEnabled(false);
        user.setTotpSecret(null);
        userRepository.save(user);
    }

    @Override
    public LoginResponseDTO verifyTwoFactor(TwoFactorVerifyDTO request) {
        User user = userRepository.findByPendingTwoFactorToken(request.getPendingToken())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid or expired token"));

        if (user.getPendingTwoFactorTokenExpiresAt().isBefore(LocalDateTime.now())) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Token expired, please login again");
        }

        if (!verifyTotpCode(user, request.getTotpCode())) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid TOTP code");
        }

        user.setPendingTwoFactorToken(null);
        user.setPendingTwoFactorTokenExpiresAt(null);
        userRepository.save(user);

        String accessToken = jwtService.generateToken(user);
        String refreshToken = refreshTokenService.createOrReplace(user).getToken();
        return new LoginResponseDTO(accessToken, refreshToken, user.getRole().name());
    }

//    private boolean verifyTotpCode(String secret, String code) {
//        try {
//            CodeGenerator codeGenerator = new DefaultCodeGenerator();
//            TimeProvider timeProvider = new SystemTimeProvider();
//            CodeVerifier verifier = new DefaultCodeVerifier(codeGenerator, timeProvider);
//            return verifier.isValidCode(secret, code);
//        } catch (Exception e) {
//            return false;
//        }
//    }

    private boolean verifyTotpCode(User user, String code) {
        try {
            if (code.equals(user.getLastUsedTotpCode())) {
                return false;
            }
            CodeGenerator codeGenerator = new DefaultCodeGenerator();
            TimeProvider timeProvider = new SystemTimeProvider();
            CodeVerifier verifier = new DefaultCodeVerifier(codeGenerator, timeProvider);
            boolean valid = verifier.isValidCode(user.getTotpSecret(), code);
            if (valid) {
                user.setLastUsedTotpCode(code);
                userRepository.save(user);
            }
            return valid;
        } catch (Exception e) {
            return false;
        }
    }
}
