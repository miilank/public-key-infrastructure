package com.ib.backend.controller;

import com.ib.backend.dto.certificate.CrlDTO;
import com.ib.backend.service.CertificateService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/crls")
@RequiredArgsConstructor
public class CRLController {

    private final CertificateService certificateService;

    @GetMapping(value = "/{issuerSerial}.crl",
                produces = "application/pkix-crl")
    public ResponseEntity<byte[]> getCRL(@PathVariable String issuerSerial) {
        byte[] crlBytes = certificateService.getCRL(issuerSerial);

        return ResponseEntity.ok()
                .contentType(MediaType.parseMediaType("application/pkix-crl"))
                .header(
                        HttpHeaders.CONTENT_DISPOSITION,
                        "inline; filename=\"" + issuerSerial + ".crl\""
                )
                .body(crlBytes);
    }

    @GetMapping("/available-crls")
    public ResponseEntity<List<CrlDTO>> getAvailableCRLs(Authentication auth) {
        return ResponseEntity.ok(certificateService.getAvailableCrls(auth));
    }
}
