package com.ib.backend.controller;

import com.ib.backend.dto.certificate.*;
import com.ib.backend.service.CertificateService;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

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
    @PreAuthorize("hasRole('USER')")
    public ResponseEntity<List<CertificateDTO>> getMyCertificates(
            @AuthenticationPrincipal String email) {
        return ResponseEntity.ok(
                certificateService.getMyCertificates(email)
        );
    }

    @GetMapping("/all")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<List<CertificateDTO>> getAllCertificates() {
        return ResponseEntity.ok(
                certificateService.getAllCertificates()
        );
    }

    @GetMapping("/organization")
    @PreAuthorize("hasRole('CA')")
    public ResponseEntity<List<CertificateDTO>> getOrganizationCertificates(Authentication auth) {
        return ResponseEntity.ok(
                certificateService.getOrganizationCertificates(auth.getName())
        );
    }

    @PostMapping
    @PreAuthorize("hasAnyRole('ADMIN','CA')")
    public ResponseEntity<Void> createCertificate(@RequestBody CertificateCreationDTO request, Authentication auth) {
        try {
            certificateService.createCertificate(request, auth);
        } catch (ResponseStatusException e) {
            throw e;
        }
        catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Failed to create certificate", e);
        }
        return ResponseEntity.ok().build();
    }

    @GetMapping("/available-ca-issuers")
    @PreAuthorize("hasAnyRole('ADMIN','CA')")
    public ResponseEntity<List<AvailableIssuerDTO>> getAvailableCaIssuers(Authentication auth) {
        return ResponseEntity.ok(certificateService.getAvailableCaIssuers(auth));
    }

    @GetMapping("/{id}/download")
    @PreAuthorize("hasAnyRole('ADMIN','CA','USER')")
    public ResponseEntity<byte[]> downloadCertificate(@PathVariable Long id, @RequestParam(defaultValue = "pem") String format, Authentication auth) {
        return certificateService.downloadCertificate(id, format, auth);
    }

    @GetMapping("/{id}/download-keystore")
    @PreAuthorize("hasAnyRole('ADMIN','CA','USER')")
    public ResponseEntity<byte[]> downloadKeystore(@PathVariable Long id, @RequestParam String password, Authentication auth) {
        return certificateService.downloadKeystore(id, password, auth);
    }

    @PutMapping("/revoke")
    @PreAuthorize("hasAnyRole('USER', 'CA', 'ADMIN')")
    public ResponseEntity<Void> revokeCertificate(Authentication auth, @RequestBody CertificateRevocationDTO request) {
        certificateService.revokeCert(auth, request);
        return ResponseEntity.ok().build();
    }

    @GetMapping("/available-crl-signers")
    @PreAuthorize("hasAnyRole('ADMIN','CA')")
    public ResponseEntity<List<AvailableIssuerDTO>> getAvailableCrlSigners(Authentication auth) {
        return ResponseEntity.ok(certificateService.getAvailableCrlSigners(auth));
    }

    @PostMapping("/csr")
    @PreAuthorize("hasRole('USER')")
    public ResponseEntity<Void> issueFromCsr(@RequestBody CsrCertificateRequestDTO request, Authentication auth) {
        certificateService.issueCertificateFromCsr(request, auth);
        return ResponseEntity.ok().build();
    }

    @PostMapping("/autogenerate")
    @PreAuthorize("hasRole('USER')")
    public ResponseEntity<byte[]> autogenerate(@RequestBody AutogenerateCertificateDTO request, Authentication auth) {
        return certificateService.autogenerateCertificate(request, auth);
    }

    @GetMapping("/issuers")
    @PreAuthorize("hasRole('USER')")
    public ResponseEntity<List<AvailableIssuerDTO>> getUserIssuers(Authentication auth) {
        return ResponseEntity.ok(certificateService.getUserAvailableIssuers(auth));
    }
}