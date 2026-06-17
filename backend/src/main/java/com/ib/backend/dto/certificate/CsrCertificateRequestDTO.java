package com.ib.backend.dto.certificate;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

@Data
@AllArgsConstructor
@NoArgsConstructor
public class CsrCertificateRequestDTO {
    private String csrPem;              // .pem CSR (PKCS#10), upload-ovan kroz formu
    private String issuerSerialNumber;  // izabrani CA
    private LocalDateTime validFrom;
    private LocalDateTime validTo;
}