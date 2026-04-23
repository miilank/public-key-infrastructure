package com.ib.backend.repository;

import com.ib.backend.model.OrganizationKey;
import com.ib.backend.model.Organization;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface OrganizationKeyRepository extends JpaRepository<OrganizationKey, Long> {
    Optional<OrganizationKey> findByOrganization(Organization organization);
}