package com.ib.backend.model;

import com.ib.backend.model.enums.CertificateStatus;
import com.ib.backend.model.enums.CertificateType;
import jakarta.persistence.*;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

@Entity
@Table(name = "certificates")
@Data
@NoArgsConstructor
@AllArgsConstructor
public class Certificate {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private String commonName;         // CN - ime osobe ili servera
    private String organizationName;   // O  - naziv organizacije
    private String organizationUnit;   // OU - odjeljenje
    private String locality;           // L  - grad
    private String state;              // S  - provincija
    private String country;            // C  - dvoslovni kod drzave
    private String email;              // E  - email

    private LocalDateTime validFrom;
    private LocalDateTime validTo;

    @Enumerated(EnumType.STRING)
    private CertificateType type;

    @Enumerated(EnumType.STRING)
    private CertificateStatus status;

    @Column(unique = true)
    private String serialNumber;

    // CA certificate that signed this certificate (null for Root CA)
    @ManyToOne
    private Certificate issuer;

    // User who owns this certificate (null for CA certificates)
    @ManyToOne
    private User user;

    // Organization that this certificate belongs to
    @ManyToOne
    private Organization organization;

    // Private key encrypted with organization key
    private String encryptedPrivateKey;

    // Full certificate in PEM format (contains public key and signature)
    @Column(columnDefinition = "TEXT")
    private String certificateData;
}