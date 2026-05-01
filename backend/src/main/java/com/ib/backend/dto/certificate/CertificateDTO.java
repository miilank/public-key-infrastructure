package com.ib.backend.dto.certificate;

import com.ib.backend.model.enums.CertificateStatus;
import com.ib.backend.model.enums.CertificateType;
import lombok.Data;

import java.time.LocalDateTime;

@Data
public class CertificateDTO {
    private Long id;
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
    private CertificateStatus status;
    private String serialNumber;
    private String issuerCommonName;
    private String certificateData;
}