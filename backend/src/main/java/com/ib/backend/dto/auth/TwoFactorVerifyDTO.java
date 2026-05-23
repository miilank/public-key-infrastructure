package com.ib.backend.dto.auth;

import lombok.Data;

@Data
public class TwoFactorVerifyDTO {
    private String pendingToken;
    private String totpCode;
}