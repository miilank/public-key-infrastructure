package com.ib.backend.repository;

import com.ib.backend.model.Certificate;
import com.ib.backend.model.Organization;
import com.ib.backend.model.User;
import com.ib.backend.model.enums.CertificateType;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface CertificateRepository extends JpaRepository<Certificate, Long> {
    List<Certificate> findByUserAndType(User user, CertificateType type);
    Optional<Certificate> findBySerialNumber(String serialNumber);
    List<Certificate> findByOrganization(Organization organization);
}