package com.ib.backend.model;

import jakarta.persistence.*;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.cert.CRLException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509CRL;
import java.time.LocalDateTime;
import java.util.List;

@Entity
@Table(name = "crls")
@Data
@NoArgsConstructor
@AllArgsConstructor
public class CRL {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false)
    LocalDateTime dateModified;

    @ManyToOne(optional = false)
    private Organization org;

    @ManyToOne(optional = false)
    private Certificate issuer;

    @Column(nullable = false)
    private String issuerSerialNumber;

    @Column(columnDefinition = "TEXT")
    String CRLData;

    @Transient
    public X509CRL getX509CRL() throws CertificateException, CRLException {
        if (CRLData == null || CRLData.isBlank()) {
            throw new CRLException("CRL data is empty");
        }

        CertificateFactory certificateFactory = CertificateFactory.getInstance("X.509");

        return (X509CRL) certificateFactory.generateCRL(
                new ByteArrayInputStream(CRLData.getBytes(StandardCharsets.US_ASCII))
        );
    }
}
