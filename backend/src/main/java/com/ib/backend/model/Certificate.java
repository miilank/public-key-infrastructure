package com.ib.backend.model;

import com.ib.backend.model.enums.CertificateStatus;
import com.ib.backend.model.enums.CertificateType;
import jakarta.persistence.*;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.openssl.PEMParser;

import java.io.IOException;
import java.io.StringReader;
import java.security.PublicKey;
import java.security.cert.CertificateException;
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

    public X500Name getX500Name() throws IOException {
        try (PEMParser parser = new PEMParser(new StringReader(certificateData))) {
            X509CertificateHolder holder = (X509CertificateHolder) parser.readObject();
            return holder.getSubject();
        }
    }

    public PublicKey getPublicKey() throws IOException {
        try (PEMParser parser = new PEMParser(new StringReader(certificateData))) {
            X509CertificateHolder holder = (X509CertificateHolder) parser.readObject();
            return new JcaX509CertificateConverter()
                    .setProvider("BC")
                    .getCertificate(holder)
                    .getPublicKey();
        } catch (CertificateException e) {
            throw new RuntimeException(e);
        }
    }
}