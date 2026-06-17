package com.ib.backend.service;

import com.ib.backend.dto.certificate.*;
import com.ib.backend.model.Certificate;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;

import java.util.List;

public interface CertificateService {

    List<CertificateDTO> getMyCertificates(String email);

    Certificate createCertificate(CertificateCreationDTO request, Authentication auth) throws Exception;

    List<CertificateDTO> getAllCertificates();

    List<CertificateDTO> getOrganizationCertificates(String email);

    List<AvailableIssuerDTO> getAvailableCaIssuers(Authentication auth);

    List<AvailableIssuerDTO> getAvailableCrlSigners(Authentication auth);

    ResponseEntity<byte[]> downloadCertificate(Long id, String format, Authentication auth);

    ResponseEntity<byte[]> downloadKeystore(Long id, String password, Authentication auth);

    void revokeCert(Authentication auth, CertificateRevocationDTO request);

    byte[] getCRL(String issuerSerial);

    List<CrlDTO> getAvailableCrls(Authentication auth);

    Certificate issueCertificateFromCsr(CsrCertificateRequestDTO request, Authentication auth);

    ResponseEntity<byte[]> autogenerateCertificate(AutogenerateCertificateDTO request, Authentication auth);

    List<AvailableIssuerDTO> getUserAvailableIssuers(Authentication auth);
}