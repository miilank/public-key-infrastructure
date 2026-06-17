package com.ib.backend.dto.certificate;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.bouncycastle.asn1.x509.CRLReason;

@Data
@AllArgsConstructor
@NoArgsConstructor
public class CertificateRevocationDTO {
    private String targetSerial;
    private RevocationReason reason;
}
