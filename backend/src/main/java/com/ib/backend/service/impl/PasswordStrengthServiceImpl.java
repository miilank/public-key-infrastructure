package com.ib.backend.service.impl;

import com.ib.backend.dto.auth.RegisterRequestDTO;
import com.ib.backend.service.PasswordStrengthService;
import com.nulabinc.zxcvbn.Strength;
import com.nulabinc.zxcvbn.Zxcvbn;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;
import org.springframework.web.server.ResponseStatusException;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.stream.Stream;

@Service
public class PasswordStrengthServiceImpl implements PasswordStrengthService {
    private final RestClient restClient;
    private static final int MIN_PASSWORD_LENGTH = 8;
    private static final int MAX_PASSWORD_LENGTH = 128;
    private static final int COMMON_PASSWORD_MAX_GUESSES = 1000000;
    private final Zxcvbn zxcvbn = new Zxcvbn();

    public PasswordStrengthServiceImpl() {
        RestClient.Builder builder = RestClient.builder();
        SimpleClientHttpRequestFactory requestFactory = new SimpleClientHttpRequestFactory();
        requestFactory.setConnectTimeout(2000);
        requestFactory.setReadTimeout(3000);

        this.restClient = builder
                .baseUrl("https://api.pwnedpasswords.com")
                .requestFactory(requestFactory)
                .defaultHeader(HttpHeaders.USER_AGENT, "ib-team15-project")
                .defaultHeader("Add-Padding", "true")
                .build();
    }

    @Override
    public void validatePassword(String password) {
        if (password == null || password.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Password is required.");
        }

        if (password.length() < MIN_PASSWORD_LENGTH) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Password must be at least 8 characters.");
        }

        if (password.length() > MAX_PASSWORD_LENGTH) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Password must be at shorter than 128 characters.");
        }

        if (isPwned(password)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "This password appears in known data breaches. Please choose a different one.");
        }

        Strength strength = zxcvbn.measure(password);
        int score = strength.getScore();
        double guesses = strength.getGuesses();

        boolean tooEasy = Double.isFinite(guesses)
                && guesses < COMMON_PASSWORD_MAX_GUESSES;

        if (tooEasy || score <= 1) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "This password is too common or easy to guess.");
        }
    }

    @Override
    public void validateRegistrationPassword(RegisterRequestDTO request) {
        String password = request.getPassword();
        if (password == null || password.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Password is required.");
        }

        if (password.length() < MIN_PASSWORD_LENGTH) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Password must be at least 8 characters.");
        }

        if (password.length() > MAX_PASSWORD_LENGTH) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Password must be at shorter than 128 characters.");
        }

        if(!Objects.equals(password, request.getConfirmPassword())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Password do not match.");
        }

        if (isPwned(password)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "This password appears in known data breaches. Please choose a different one.");
        }

        List<String> sanitizedInfo = Stream.of(
                        request.getEmail(),
                        request.getFirstName(),
                        request.getLastName(),
                        request.getOrganization()
                )
                .filter(Objects::nonNull)
                .filter(value -> !value.isBlank())
                .toList();

        Strength strength = zxcvbn.measure(password, sanitizedInfo);
        int score = strength.getScore();
        double guesses = strength.getGuesses();

        boolean tooEasy = Double.isFinite(guesses)
                && guesses < COMMON_PASSWORD_MAX_GUESSES;

        if (tooEasy || score <= 1) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "This password is too common or easy to guess.");
        }
    }

    public boolean isPwned(String password) {
        String sha1 = sha1Hex(password);

        String prefix = sha1.substring(0, 5);
        String suffix = sha1.substring(5);

        String response = restClient.get()
                .uri("/range/{prefix}", prefix)
                .retrieve()
                .body(String.class);

        if (response == null || response.isBlank()) {
            throw new IllegalStateException("Could not verify password breach status");
        }

        return response.lines()
                .map(line -> line.split(":", 2))
                .anyMatch(parts ->
                        parts.length == 2
                        && parts[0].equalsIgnoreCase(suffix)
                        && parseCount(parts[1]) > 0
                );
    }

    private static String sha1Hex(String password) {
        try {
            byte[] digest = MessageDigest
                    .getInstance("SHA-1")
                    .digest(password.getBytes(StandardCharsets.UTF_8));

            return HexFormat.of()
                    .withUpperCase()
                    .formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-1 algorithm is unavailable", e);
        }
    }

    private static long parseCount(String value) {
        try {
            return Long.parseLong(value.trim());
        } catch (NumberFormatException e) {
            return 0;
        }
    }
}
