package com.ib.backend.dto.certificate;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

@Data
@AllArgsConstructor
@NoArgsConstructor
public class AutogenerateCertificateDTO {
    private String commonName;
    private String organizationName;
    private String organizationUnit;
    private String locality;
    private String state;
    private String country;
    private String email;
    private String surname;
    private String givenName;

    private LocalDateTime validFrom;
    private LocalDateTime validTo;

    private String issuerSerialNumber;  // izabrani CA
    private String keystorePassword;    // za .p12 koji se vraca odmah

    private List<SanEntryDTO> subjectAlternativeNames = new ArrayList<>();
    private List<String> extendedKeyUsages = new ArrayList<>();
}