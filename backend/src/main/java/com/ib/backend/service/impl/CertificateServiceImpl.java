package com.ib.backend.service.impl;

import com.ib.backend.dto.certificate.CertificateDTO;
import com.ib.backend.model.Certificate;
import com.ib.backend.model.User;
import com.ib.backend.model.enums.CertificateType;
import com.ib.backend.repository.CertificateRepository;
import com.ib.backend.repository.UserRepository;
import com.ib.backend.service.CertificateService;
import org.springframework.stereotype.Service;

import java.util.List;

@Service
public class CertificateServiceImpl implements CertificateService {

    private final CertificateRepository certificateRepository;
    private final UserRepository userRepository;

    public CertificateServiceImpl(CertificateRepository certificateRepository,
                              UserRepository userRepository) {
        this.certificateRepository = certificateRepository;
        this.userRepository = userRepository;
    }

    public List<CertificateDTO> getMyCertificates(String email) {
        System.out.println("Looking for user with email: " + email);
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new RuntimeException("User not found"));

        return certificateRepository
                .findByUserAndType(user, CertificateType.END_ENTITY)
                .stream()
                .map(this::toDTO)
                .toList();
    }

    private CertificateDTO toDTO(Certificate cert) {
        CertificateDTO dto = new CertificateDTO();
        dto.setId(cert.getId());
        dto.setCommonName(cert.getCommonName());
        dto.setOrganizationName(cert.getOrganizationName());
        dto.setOrganizationUnit(cert.getOrganizationUnit());
        dto.setLocality(cert.getLocality());
        dto.setState(cert.getState());
        dto.setCountry(cert.getCountry());
        dto.setEmail(cert.getEmail());
        dto.setValidFrom(cert.getValidFrom());
        dto.setValidTo(cert.getValidTo());
        dto.setType(cert.getType());
        dto.setStatus(cert.getStatus());
        dto.setSerialNumber(cert.getSerialNumber());
        if (cert.getIssuer() != null) {
            dto.setIssuerCommonName(cert.getIssuer().getCommonName());
        }
        return dto;
    }
}