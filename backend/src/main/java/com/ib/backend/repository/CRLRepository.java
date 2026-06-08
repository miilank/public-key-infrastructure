package com.ib.backend.repository;

import com.ib.backend.model.CRL;
import com.ib.backend.model.Certificate;
import com.ib.backend.model.Organization;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface CRLRepository extends JpaRepository<CRL, Long>  {
    Optional<CRL> findTopByOrgOrderByDateModifiedDesc(Organization org);

    Optional<CRL> findTopByIssuerSerialNumberOrderByDateModifiedDesc(String issuerSerial);
}
