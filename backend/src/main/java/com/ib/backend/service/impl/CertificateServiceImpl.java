package com.ib.backend.service.impl;

import com.ib.backend.dto.certificate.CertificateCreationDTO;
import com.ib.backend.dto.certificate.CertificateDTO;
import com.ib.backend.model.Certificate;
import com.ib.backend.model.Organization;
import com.ib.backend.model.User;
import com.ib.backend.model.enums.CertificateStatus;
import com.ib.backend.model.enums.CertificateType;
import com.ib.backend.repository.CertificateRepository;
import com.ib.backend.repository.OrganizationRepository;
import com.ib.backend.repository.UserRepository;
import com.ib.backend.service.CertificateService;
import com.ib.backend.service.KeyManagementService;
import lombok.AllArgsConstructor;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.io.StringWriter;
import java.math.BigInteger;
import java.security.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.Date;
import java.util.List;

@Service
@AllArgsConstructor
public class CertificateServiceImpl implements CertificateService {

    private final CertificateRepository certificateRepository;
    private final OrganizationRepository organizationRepository;
    private final UserRepository userRepository;
    private final KeyManagementService keyManagementService;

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

    public Certificate createCertificate(CertificateCreationDTO request) throws Exception, ResponseStatusException {
        //TODO: auth checking
        PrivateKey signingKey;
        PrivateKey privateKey = null;
        KeyFactory keyFactory = KeyFactory.getInstance("RSA");

        if (request.getType() == CertificateType.ROOT && request.getIssuerCertificateId() != null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Root certificates cannot have an issuer.");
        }
        if (request.getType() != CertificateType.ROOT && request.getIssuerCertificateId() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Non-root certificates need an issuer.");
        }

        if (request.getType() == CertificateType.INTERMEDIATE || request.getType() == CertificateType.ROOT) {
            byte[] keyBytes = Base64.getDecoder().decode(request.getSubjectPrivateKeyBase64());
            PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(keyBytes);
            privateKey = keyFactory.generatePrivate(spec);
        }

        // Figure out signing key
        if (request.getType() == CertificateType.END_ENTITY || request.getType() == CertificateType.INTERMEDIATE) {
            Organization org = organizationRepository.findById(request.getOrganizationId()).orElseThrow(() ->
                    new ResponseStatusException(HttpStatus.NOT_FOUND, "Organization not found."));

            Certificate cert = certificateRepository.findById(request.getIssuerCertificateId()).orElseThrow(() ->
                    new ResponseStatusException(HttpStatus.NOT_FOUND, "Issuing certificate not found."));

            String decryptedKey = keyManagementService.decryptPrivateKey(cert.getEncryptedPrivateKey(), org);
            byte[] issuerKeyBytes = Base64.getDecoder().decode(decryptedKey);
            PKCS8EncodedKeySpec issuerSpec = new PKCS8EncodedKeySpec(issuerKeyBytes);
            signingKey = keyFactory.generatePrivate(issuerSpec);
        } else if (request.getType() == CertificateType.ROOT) {
            signingKey = privateKey;
        } else {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Certificate type null or unrecognized.");
        }

        Certificate cert = createCertificate(request, signingKey);

        if (request.getType() == CertificateType.INTERMEDIATE || request.getType() == CertificateType.ROOT) {
            Organization organization = cert.getOrganization();
            if (organization == null) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                        "Certificate requires organization for encryption");
            }

            String encryptedKey = keyManagementService.encryptPrivateKey(request.getSubjectPrivateKeyBase64(), organization);
            cert.setEncryptedPrivateKey(encryptedKey);
        }

        return certificateRepository.save(cert);
    }


    private Certificate createCertificate(CertificateCreationDTO request, PrivateKey signingKey) throws Exception {
        Long issuerId = request.getIssuerCertificateId();

        X500Name issuerName = null;
        Certificate issuer = null;

        if(issuerId != null) {
            issuer = certificateRepository.findById(issuerId)
                    .orElseThrow(() -> new IllegalArgumentException("Issuer certificate not found"));

            if (issuer.getStatus() == CertificateStatus.REVOKED) {
                throw new ResponseStatusException(HttpStatus.GONE, "Issuer certificate has been revoked");
            }
            if (issuer.getValidTo().isBefore(LocalDateTime.now())) {
                throw new ResponseStatusException(HttpStatus.GONE, "Issuer certificate has expired");
            }
            if (issuer.getValidFrom().isAfter(LocalDateTime.now())) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Issuer certificate is not yet valid");
            }
            if (issuer.getType() == CertificateType.END_ENTITY) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "End-entity certificates cannot issue other certificates");
            }
            try {
                issuerName = issuer.getX500Name();
            } catch (Exception e) {
                throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Issuer certificate found, but could not be read", e);
            }
            if (!issuer.verifySignature()) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid issuer signature");
            }
        }

        X500NameBuilder builder = new X500NameBuilder(BCStyle.INSTANCE);
        if (request.getCommonName() != null) builder.addRDN(BCStyle.CN, request.getCommonName());
        if (request.getOrganizationName() != null) builder.addRDN(BCStyle.O,  request.getOrganizationName());
        if (request.getOrganizationUnit() != null) builder.addRDN(BCStyle.OU, request.getOrganizationUnit());
        if (request.getLocality() != null) builder.addRDN(BCStyle.L,  request.getLocality());
        if (request.getState() != null) builder.addRDN(BCStyle.ST, request.getState());
        if (request.getCountry() != null) builder.addRDN(BCStyle.C,  request.getCountry());
        if (request.getEmail() != null) builder.addRDN(BCStyle.E,  request.getEmail());
        X500Name name = builder.build();

        PublicKey publicKey;
        try {
            byte[] keyBytes = Base64.getDecoder().decode(request.getSubjectPublicKeyBase64());
            X509EncodedKeySpec spec = new X509EncodedKeySpec(keyBytes);
            publicKey = KeyFactory.getInstance("RSA").generatePublic(spec);
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_CONTENT, "Failed to parse public key", e);
        }

        BigInteger serialNumber = new BigInteger(128, new SecureRandom());
        X509v3CertificateBuilder certBuilder;
        if(issuerName != null) {
            certBuilder = new JcaX509v3CertificateBuilder(
                    issuerName,
                    serialNumber,
                    Date.from(request.getValidFrom().toInstant(ZoneOffset.UTC)),
                    Date.from(request.getValidTo().toInstant(ZoneOffset.UTC)),
                    name,
                    publicKey
            );
        } else {
            // Self Signed
            certBuilder = new JcaX509v3CertificateBuilder(
                    name,
                    serialNumber,
                    Date.from(request.getValidFrom().toInstant(ZoneOffset.UTC)),
                    Date.from(request.getValidTo().toInstant(ZoneOffset.UTC)),
                    name,
                    publicKey
            );
        }


        JcaX509ExtensionUtils extUtils = new JcaX509ExtensionUtils();

        certBuilder.addExtension(
                Extension.subjectKeyIdentifier,
                false,
                extUtils.createSubjectKeyIdentifier(publicKey)
        );

        if (issuer != null) {
            PublicKey issuerPublicKey = issuer.getPublicKey();
            certBuilder.addExtension(
                    Extension.authorityKeyIdentifier,
                    false,
                    extUtils.createAuthorityKeyIdentifier(issuerPublicKey)
            );
        } else {
            // Self-signed
            certBuilder.addExtension(
                    Extension.authorityKeyIdentifier,
                    false,
                    extUtils.createAuthorityKeyIdentifier(publicKey)
            );
        }

        switch (request.getType()) {
            case ROOT, INTERMEDIATE -> {
                certBuilder.addExtension(Extension.basicConstraints, true,
                        new BasicConstraints(true));

                certBuilder.addExtension(Extension.keyUsage, true,
                        new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
            }
            case END_ENTITY -> {
                certBuilder.addExtension(Extension.basicConstraints, true,
                        new BasicConstraints(false));

                certBuilder.addExtension(Extension.keyUsage, true,
                        new KeyUsage(KeyUsage.digitalSignature | KeyUsage.keyEncipherment));
            }
        }

        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSAEncryption")
                .setProvider("BC")
                .build(signingKey);

        X509CertificateHolder certHolder = certBuilder.build(signer);

        StringWriter sw = new StringWriter();
        try (JcaPEMWriter writer = new JcaPEMWriter(sw)) {
            writer.writeObject(certHolder);
        }
        String pemCert = sw.toString();

        Certificate entity = new Certificate();
        entity.setCommonName(request.getCommonName());
        entity.setOrganizationName(request.getOrganizationName());
        entity.setOrganizationUnit(request.getOrganizationUnit());
        entity.setLocality(request.getLocality());
        entity.setState(request.getState());
        entity.setCountry(request.getCountry());
        entity.setEmail(request.getEmail());
        entity.setValidFrom(request.getValidFrom());
        entity.setValidTo(request.getValidTo());
        entity.setType(request.getType());
        entity.setStatus(CertificateStatus.ACTIVE);
        entity.setSerialNumber(serialNumber.toString(16).toUpperCase());
        entity.setIssuer(issuer);
        entity.setCertificateData(pemCert);

        // encryptedPrivateKey should be set afterwards if autogenerating
        entity.setEncryptedPrivateKey(null);

        if (request.getUserId() != null) { // TODO: Replace with jwt
            entity.setUser(userRepository.getReferenceById(request.getUserId()));
        }

        if (request.getOrganizationId() != null) {
            Organization org = organizationRepository.findById(request.getOrganizationId()).orElseThrow( () ->
                    new ResponseStatusException(HttpStatus.NOT_FOUND, "Organization not found."));

            entity.setOrganization(org);
        }

        return entity;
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