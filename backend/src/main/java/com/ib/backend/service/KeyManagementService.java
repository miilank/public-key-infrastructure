package com.ib.backend.service;

import com.ib.backend.model.Organization;

public interface KeyManagementService {
    void generateOrgKey(Organization organization);
    String getOrgKey(Organization organization);
    String encryptPrivateKey(String privateKeyPem, Organization organization);
    String decryptPrivateKey(String encryptedPrivateKey, Organization organization);
}