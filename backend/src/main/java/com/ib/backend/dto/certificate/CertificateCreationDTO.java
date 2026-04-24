package com.ib.backend.dto.certificate;

import com.ib.backend.model.enums.CertificateType;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

@Data
@AllArgsConstructor @NoArgsConstructor
public class CertificateCreationDTO {
    private String commonName;
    private String organizationName;
    private String organizationUnit;
    private String locality;
    private String state;
    private String country;
    private String email;

    private LocalDateTime validFrom;
    private LocalDateTime validTo;
    private CertificateType type;

    private String publicKeyBase64;
    private String privateKeyBase64; // For root and CA
    private Long issuerCertificateId;
    
    private Integer userId;
    private Integer organizationId;
}
