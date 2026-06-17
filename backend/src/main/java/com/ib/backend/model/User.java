package com.ib.backend.model;

import com.ib.backend.model.enums.UserRole;
import jakarta.persistence.*;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.security.PublicKey;
import java.time.LocalDateTime;

@Entity
@Table(name = "users")
@Data
@NoArgsConstructor
@AllArgsConstructor
public class User {

    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Integer id;

    @Column(nullable = false, unique = true)
    private String email;

    @Column
    private String password;   // hashed

    @Column(nullable = false)
    private String firstName;

    @Column(nullable = false)
    private String lastName;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private UserRole role;

    @Column(nullable=false)
    private String organization;

    @Column(columnDefinition = "TEXT")
    private String publicKey;

    @Column(nullable = false)
    private boolean activated = false;

    @Column
    private String verificationChallengeSolution;

    @Column
    private String activationToken;

    @Column
    private LocalDateTime activationTokenExpiresAt;

    @Column
    private String passwordChallengeSolution;

    @Column
    private String totpSecret;

    @Column(nullable = false)
    private boolean twoFactorEnabled = false;

    @Column
    private String pendingTwoFactorToken;

    @Column
    private LocalDateTime pendingTwoFactorTokenExpiresAt;

    @Column
    private String lastUsedTotpCode;
}

