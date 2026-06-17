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
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.security.SignatureException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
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

    @ManyToOne
    private Certificate crlIssuer;

    // User who owns this certificate (null for CA certificates)
    @ManyToOne
    private User user;

    // Organization that this certificate belongs to
    @ManyToOne
    private Organization organization;

    // Private key encrypted with organization key
    @Column(columnDefinition = "TEXT")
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

    public boolean verifySignature() {
        try {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");

            X509Certificate cert = (X509Certificate) cf.generateCertificate(
                    new ByteArrayInputStream(certificateData.getBytes(StandardCharsets.UTF_8))
            );

            if (type == CertificateType.ROOT) {
                cert.verify(cert.getPublicKey());
            } else {
                if (issuer == null) {
                    throw new IllegalStateException("Non-root certificate missing issuer");
                }

                X509Certificate issuerCert = (X509Certificate) cf.generateCertificate(
                        new ByteArrayInputStream(issuer.getCertificateData().getBytes(StandardCharsets.UTF_8))
                );

                cert.verify(issuerCert.getPublicKey());
            }

            return true;

        } catch (SignatureException e) {
            return false;
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Could not verify certificate signature", e);
        }
    }
}