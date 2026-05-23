package com.ib.backend.dto.auth;

import lombok.AllArgsConstructor;
import lombok.Data;

@Data
@AllArgsConstructor
public class TwoFactorSetupResponseDTO {
    private String secret;
    private String qrCodeUrl; // data URI za prikaz QR koda
}