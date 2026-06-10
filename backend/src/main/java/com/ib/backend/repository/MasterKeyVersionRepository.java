package com.ib.backend.repository;

import com.ib.backend.model.MasterKeyVersion;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface MasterKeyVersionRepository extends JpaRepository<MasterKeyVersion, Long> {

    Optional<MasterKeyVersion> findByActiveTrue();

    Optional<MasterKeyVersion> findByVersion(Integer version);

    List<MasterKeyVersion> findAllByOrderByVersionDesc();
}