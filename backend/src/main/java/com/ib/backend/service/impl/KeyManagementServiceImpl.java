package com.ib.backend.service.impl;

import com.ib.backend.model.Organization;
import com.ib.backend.model.OrganizationKey;
import com.ib.backend.repository.OrganizationKeyRepository;
import com.ib.backend.service.CryptoService;
import com.ib.backend.service.KeyManagementService;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class KeyManagementServiceImpl implements KeyManagementService {

    private final CryptoService cryptoService;
    private final OrganizationKeyRepository organizationKeyRepository;

    @Value("${encryption.master-key}")
    private String masterKey;

    private String getMasterKeyBase64() {
        return masterKey;
    }

    @Override
    public void generateOrgKey(Organization organization) {
        String orgKey = cryptoService.generateKey();
        String encryptedOrgKey = cryptoService.encrypt(orgKey, getMasterKeyBase64());

        OrganizationKey organizationKey = new OrganizationKey();
        organizationKey.setEncryptedKey(encryptedOrgKey);
        organizationKey.setOrganization(organization);

        organizationKeyRepository.save(organizationKey);
    }

    @Override
    public String getOrgKey(Organization organization) {
        OrganizationKey orgKeyEntity = organizationKeyRepository
                .findByOrganization(organization)
                .orElseThrow(() -> new RuntimeException("Org key not found for: " + organization.getName()));

        return cryptoService.decrypt(orgKeyEntity.getEncryptedKey(), getMasterKeyBase64());
    }

    @Override
    public String encryptPrivateKey(String privateKeyPem, Organization organization) {
        String orgKey = getOrgKey(organization);
        return cryptoService.encrypt(privateKeyPem, orgKey);
    }

    @Override
    public String decryptPrivateKey(String encryptedPrivateKey, Organization organization) {
        String orgKey = getOrgKey(organization);
        return cryptoService.decrypt(encryptedPrivateKey, orgKey);
    }
}