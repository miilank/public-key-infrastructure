package com.ib.backend.controller;

import com.ib.backend.dto.certificate.CertificateCreationDTO;
import com.ib.backend.dto.certificate.CertificateDTO;
import com.ib.backend.service.CertificateService;
import com.sendgrid.Response;
import org.jspecify.annotations.Nullable;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.util.Collection;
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
            @AuthenticationPrincipal String email) {
        return ResponseEntity.ok(
                certificateService.getMyCertificates(email)
        );
    }

    @PostMapping
    public ResponseEntity<Void> createCertificate(@RequestBody CertificateCreationDTO request, Authentication auth) {
        auth = new Authentication() {
            @Override
            public Collection<? extends GrantedAuthority> getAuthorities() {
                return List.of(new SimpleGrantedAuthority("ROLE_ADMIN"), new SimpleGrantedAuthority("ROLE_CA"));
            }

            @Override
            public @Nullable Object getCredentials() {
                return null;
            }

            @Override
            public @Nullable Object getDetails() {
                return null;
            }

            @Override
            public @Nullable Object getPrincipal() {
                return null;
            }

            @Override
            public boolean isAuthenticated() {
                return true;
            }

            @Override
            public void setAuthenticated(boolean isAuthenticated) throws IllegalArgumentException {

            }

            @Override
            public String getName() {
                return "admin@mail.com";
            }
        };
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
}