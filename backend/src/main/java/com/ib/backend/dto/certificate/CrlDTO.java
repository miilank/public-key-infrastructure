package com.ib.backend.dto.certificate;

import com.ib.backend.model.CRL;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

@Data
@AllArgsConstructor
@NoArgsConstructor
public class CrlDTO {
    private Long id;
    LocalDateTime dateModified;
    String issuerName;
    String issuerOrganization;
    private String issuerSerialNumber;
    String CRLData;

    public CrlDTO(CRL crl) {
        issuerSerialNumber = crl.getIssuerSerialNumber();
        issuerName = crl.getIssuer().getCommonName();
        issuerOrganization = crl.getIssuer().getOrganization().getName();
        dateModified = crl.getDateModified();
    }
}
