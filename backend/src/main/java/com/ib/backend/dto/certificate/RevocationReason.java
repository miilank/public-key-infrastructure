package com.ib.backend.dto.certificate;
import org.bouncycastle.asn1.x509.CRLReason;

public enum RevocationReason {
    unspecified(CRLReason.unspecified),
    keyCompromise(CRLReason.keyCompromise),
    cACompromise(CRLReason.cACompromise),
    affiliationChanged(CRLReason.affiliationChanged),
    superseded(CRLReason.superseded),
    cessationOfOperation(CRLReason.cessationOfOperation),
    certificateHold(CRLReason.certificateHold),
    removeFromCRL(CRLReason.removeFromCRL),
    privilegeWithdrawn(CRLReason.privilegeWithdrawn),
    aACompromise(CRLReason.aACompromise);

    private final int bcReasonCode;

    RevocationReason(int bcReasonCode) {
        this.bcReasonCode = bcReasonCode;
    }

    public CRLReason toBCReason() {
        return CRLReason.lookup(bcReasonCode);
    }

    public int toBCReasonCode() {
        return bcReasonCode;
    }
}
