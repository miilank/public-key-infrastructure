package com.ib.backend.dto.certificate;

import com.ib.backend.model.enums.CertificateType;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

@Data
@AllArgsConstructor @NoArgsConstructor
public class CertificateCreationDTO {
    private String userEmail;

    private String commonName;
    private String organizationName;
    private String organizationUnit;
    private String locality;
    private String state;
    private String country;

    private String crlSignerSerialNumber;

    private String email;
    private String surname;
    private String givenName;

    private LocalDateTime validFrom;
    private LocalDateTime validTo;

    private CertificateType type;
    private String issuerCertificateSerialNum;

    private String subjectPublicKeyBase64;
    private String subjectPrivateKeyBase64; // For root and CA

    private List<SanEntryDTO> subjectAlternativeNames = new ArrayList<>();
    private List<String> extendedKeyUsages = new ArrayList<>();
}
