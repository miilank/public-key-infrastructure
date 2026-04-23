package com.ib.backend.service;

import com.ib.backend.dto.certificate.CertificateDTO;

import java.util.List;

public interface CertificateService {

    List<CertificateDTO> getMyCertificates(String email);
}