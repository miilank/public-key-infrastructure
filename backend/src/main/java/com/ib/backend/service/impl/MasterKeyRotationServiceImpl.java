package com.ib.backend.service.impl;

import com.ib.backend.model.MasterKeyVersion;
import com.ib.backend.model.OrganizationKey;
import com.ib.backend.repository.MasterKeyVersionRepository;
import com.ib.backend.repository.OrganizationKeyRepository;
import com.ib.backend.service.CryptoService;
import com.ib.backend.service.MasterKeyRotationService;
import jakarta.annotation.PostConstruct;
import jakarta.transaction.Transactional;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.List;

@Slf4j
@Service
@RequiredArgsConstructor
public class MasterKeyRotationServiceImpl implements MasterKeyRotationService {

    private final CryptoService cryptoService;
    private final MasterKeyVersionRepository masterKeyVersionRepository;
    private final OrganizationKeyRepository organizationKeyRepository;

    @Value("${encryption.master-key}")
    private String rootSecret;

    @PostConstruct
    @Transactional
    public void initializeMasterKeyIfAbsent() {
        if (masterKeyVersionRepository.findByActiveTrue().isEmpty()) {
            String newMasterKey = cryptoService.generateKey();

            MasterKeyVersion v1 = new MasterKeyVersion();
            v1.setVersion(1);

            v1.setEncryptedKeyValue(cryptoService.encrypt(newMasterKey, rootSecret));
            v1.setCreatedAt(LocalDateTime.now());
            v1.setActive(true);
            masterKeyVersionRepository.save(v1);

            migrateExistingOrgKeys(newMasterKey);
        }
    }

    private void migrateExistingOrgKeys(String newMasterKey) {
        List<OrganizationKey> allOrgKeys = organizationKeyRepository.findAll();
        if (allOrgKeys.isEmpty()) return;

        for (OrganizationKey orgKey : allOrgKeys) {
            try {
                String plainOrgKey = cryptoService.decrypt(orgKey.getEncryptedKey(), rootSecret);
                orgKey.setEncryptedKey(cryptoService.encrypt(plainOrgKey, newMasterKey));
                organizationKeyRepository.save(orgKey);
            } catch (Exception e) {
                throw new RuntimeException("Migration of org keys failed!", e);
            }
        }
    }

    @Override
    public String getActiveMasterKey() {
        MasterKeyVersion active = masterKeyVersionRepository.findByActiveTrue()
                .orElseThrow(() -> new RuntimeException("No active master key version found!"));
        return cryptoService.decrypt(active.getEncryptedKeyValue(), rootSecret);
    }

    @Scheduled(cron = "${encryption.rotation.cron}")
    @Transactional
    public void rotateMasterKey() {

        MasterKeyVersion currentVersion = masterKeyVersionRepository.findByActiveTrue()
                .orElseThrow(() -> new RuntimeException("No active master key found for rotation!"));
        String oldMasterKey = cryptoService.decrypt(currentVersion.getEncryptedKeyValue(), rootSecret);

        String newMasterKey = cryptoService.generateKey();

        MasterKeyVersion newVersion = new MasterKeyVersion();
        newVersion.setVersion(currentVersion.getVersion() + 1);
        newVersion.setEncryptedKeyValue(cryptoService.encrypt(newMasterKey, rootSecret));
        newVersion.setCreatedAt(LocalDateTime.now());
        newVersion.setActive(true);
        masterKeyVersionRepository.save(newVersion);

        currentVersion.setActive(false);
        masterKeyVersionRepository.save(currentVersion);

        reEncryptAllOrgKeys(oldMasterKey, newMasterKey);

    }

    private void reEncryptAllOrgKeys(String oldMasterKey, String newMasterKey) {
        List<OrganizationKey> allOrgKeys = organizationKeyRepository.findAll();
        for (OrganizationKey orgKey : allOrgKeys) {
            try {
                String plainOrgKey = cryptoService.decrypt(orgKey.getEncryptedKey(), oldMasterKey);
                String reEncrypted = cryptoService.encrypt(plainOrgKey, newMasterKey);
                orgKey.setEncryptedKey(reEncrypted);
                organizationKeyRepository.save(orgKey);
            } catch (Exception e) {
                throw new RuntimeException("Master key rotation aborted due to re-encryption failure!", e);
            }
        }

    }
}