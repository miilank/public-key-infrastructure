package com.ib.backend.controller;

import com.ib.backend.dto.certificate.CertificateDTO;
import com.ib.backend.service.CertificateService;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/certificates")
@CrossOrigin
public class CertificateController {

    private final CertificateService certificateService;

    public CertificateController(CertificateService certificateService) {
        this.certificateService = certificateService;
    }

    @GetMapping("/my")
    public ResponseEntity<List<CertificateDTO>> getMyCertificates(
            @AuthenticationPrincipal UserDetails userDetails) {
        return ResponseEntity.ok(
                certificateService.getMyCertificates(userDetails.getUsername())
        );
    }
}