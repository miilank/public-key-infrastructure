package com.ib.backend.dto.auth;

import lombok.Data;

@Data
public class TwoFactorEnableDTO {
    private String totpCode;
}