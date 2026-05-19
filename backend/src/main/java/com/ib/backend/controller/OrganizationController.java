package com.ib.backend.controller;

import com.ib.backend.dto.organization.OrganizationCreationDTO;
import com.ib.backend.model.Organization;
import com.ib.backend.repository.OrganizationRepository;
import com.ib.backend.service.KeyManagementService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/organizations")
@RequiredArgsConstructor
public class OrganizationController {

    private final OrganizationRepository organizationRepository;
    private final KeyManagementService keyManagementService;

    // POST /api/organizations
    @PreAuthorize("hasRole('ADMIN')")
    @PostMapping
    public ResponseEntity<Void> createOrg(@Valid @RequestBody OrganizationCreationDTO request)
    {
        Organization org = new Organization();
        org.setName(request.getName());
        Organization saved = organizationRepository.save(org);
        keyManagementService.generateOrgKey(saved);
        return ResponseEntity.ok().build();
    }
}
