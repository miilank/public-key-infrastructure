package com.ib.backend.service.impl;

import com.ib.backend.dto.certificate.AvailableIssuerDTO;
import com.ib.backend.dto.certificate.CertificateCreationDTO;
import com.ib.backend.dto.certificate.CertificateDTO;
import com.ib.backend.model.Certificate;
import com.ib.backend.model.Organization;
import com.ib.backend.model.User;
import com.ib.backend.model.enums.CertificateStatus;
import com.ib.backend.model.enums.CertificateType;
import com.ib.backend.model.enums.UserRole;
import com.ib.backend.repository.CertificateRepository;
import com.ib.backend.repository.OrganizationRepository;
import com.ib.backend.repository.UserRepository;
import com.ib.backend.service.CertificateService;
import com.ib.backend.service.KeyManagementService;
import lombok.AllArgsConstructor;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.StringWriter;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.function.Predicate;

@Service
@AllArgsConstructor
public class CertificateServiceImpl implements CertificateService {

    private final CertificateRepository certificateRepository;
    private final OrganizationRepository organizationRepository;
    private final UserRepository userRepository;
    private final KeyManagementService keyManagementService;

    @Transactional(readOnly = true)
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

    @Override
    public List<CertificateDTO> getAllCertificates() {
        return certificateRepository
                .findAll()
                .stream()
                .map(this::toDTO)
                .toList();
    }

    @Override
    @Transactional(readOnly = true)
    public List<CertificateDTO> getOrganizationCertificates(String email) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "User not found"));

        Organization org = organizationRepository.findByName(user.getOrganization())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Organization not found"));

        return certificateRepository.findByOrganization(org)
                .stream()
                .map(this::toDTO)
                .toList();
    }

    @Override
    public Certificate createCertificate(CertificateCreationDTO request, Authentication auth) {
        User user = userRepository.findByEmail(auth.getName()).orElseThrow(() ->
                new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Error fetching user.")
        );

        Organization certOrg;
        if (user.getRole() == UserRole.CA) {
            if (user.getOrganization() == null || user.getOrganization().isEmpty()) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "CA user has no organization assigned.");
            }

            certOrg = organizationRepository.findByName(user.getOrganization()).orElseThrow(() ->
                    new ResponseStatusException(HttpStatus.NOT_FOUND, "CA user's organization not found."));
        } else {
            certOrg = (request.getOrganizationName() != null && !request.getOrganizationName().isEmpty())
                    ? organizationRepository.findByName(request.getOrganizationName()).orElseThrow(() ->
                        new ResponseStatusException(HttpStatus.NOT_FOUND, "Organization not found."))
                    : null;
        }

        Certificate issuer = request.getIssuerCertificateSerialNum() != null
            ? getAndValidateIssuer(request.getIssuerCertificateSerialNum(), request, user, certOrg)
            : null;

        validateCertCreation(request, user, certOrg, issuer);

        PrivateKey signingKey;
        try {
            signingKey = resolveSigningKey(request);
        } catch (NoSuchAlgorithmException | InvalidKeySpecException e) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Server failed resolving signing key.", e);
        }

        BigInteger serialNumber = new BigInteger(128, new SecureRandom());
        String pem;
        try {
            pem = buildCertPem(request, issuer, signingKey, serialNumber);
        } catch (NoSuchAlgorithmException | IOException | OperatorCreationException e) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Server failed to build the certificate.", e);
        }
        String encryptedKey = null;
        if (request.getType() == CertificateType.INTERMEDIATE || request.getType() == CertificateType.ROOT) {
            if (certOrg == null) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                        "Certificate requires organization for encryption");
            }

            encryptedKey = keyManagementService.encryptPrivateKey(request.getSubjectPrivateKeyBase64(), certOrg);
        }

        Certificate cert = buildCertificateEntity(request, pem, serialNumber, issuer, user, certOrg, encryptedKey);

        return certificateRepository.save(cert);
    }

    Certificate getAndValidateIssuer(String serialNum, CertificateCreationDTO request,  User user, Organization certOrg) {
        Certificate issuer = certificateRepository.findBySerialNumber(serialNum)
                    .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Issuer certificate not found"));
        System.out.println(issuer.getEncryptedPrivateKey());
        System.out.println(issuer.getCertificateData());

        if (issuer.getStatus() == CertificateStatus.REVOKED) {
            throw new ResponseStatusException(HttpStatus.GONE, "Issuer certificate has been revoked");
        }
        if (issuer.getValidTo().isBefore(LocalDateTime.now())) {
            throw new ResponseStatusException(HttpStatus.GONE, "Issuer certificate has expired");
        }

        if (issuer.getValidFrom().isAfter(request.getValidFrom()) || issuer.getValidTo().isBefore(request.getValidTo())) {
            throw new ResponseStatusException(HttpStatus.GONE, "Issuer certificate cannot certify chosen dates.");
        }

        if (issuer.getValidFrom().isAfter(LocalDateTime.now())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Issuer certificate is not yet valid");
        }
        if (issuer.getType() == CertificateType.END_ENTITY) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "End-entity certificates cannot issue other certificates");
        }
        if (!issuer.verifySignature()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid issuer signature");
        }
        if (user.getRole() == UserRole.CA) {
            if (issuer.getOrganization() == null) {
                throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Issuer has no organization.");
            }

            if (!issuer.getOrganization().getName().equals(certOrg.getName())) {
                throw new ResponseStatusException(HttpStatus.FORBIDDEN,
                        "CA user may use only issuer certificates from their own organization.");
            }
        }

        return issuer;
    }

    void validateCertCreation(CertificateCreationDTO request, User user, Organization certOrg, Certificate issuer) {
        if(user.getRole() == UserRole.CA) {
            if(request.getType() == CertificateType.ROOT) throw new ResponseStatusException(HttpStatus.FORBIDDEN, "CA users cannot issue root certificates.");
            if (certOrg == null) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "CA user must belong to an organization.");
            }
            if (request.getType() == CertificateType.INTERMEDIATE || request.getType() == CertificateType.END_ENTITY) {
                if (!certOrg.getName().equals(user.getOrganization())) {
                    throw new ResponseStatusException(HttpStatus.FORBIDDEN,
                            "CA user can issue certificates only for their own organization.");
                }
            }
        }
        else if(user.getRole() == UserRole.USER) throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        if (request.getType() == CertificateType.ROOT && request.getIssuerCertificateSerialNum() != null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Root certificates cannot have an issuer.");
        }
        if (request.getType() != CertificateType.ROOT && request.getIssuerCertificateSerialNum() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Non-root certificates need an issuer.");
        }
        if ((request.getType() == CertificateType.ROOT || request.getType() == CertificateType.INTERMEDIATE)
                && certOrg == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    "Root and intermediate certificates require an organization for key encryption.");
        }
    }

    private PrivateKey resolveSigningKey(CertificateCreationDTO request) throws NoSuchAlgorithmException, InvalidKeySpecException {
        KeyFactory keyFactory = KeyFactory.getInstance("RSA");

        if (request.getType() == CertificateType.END_ENTITY || request.getType() == CertificateType.INTERMEDIATE) {
            Certificate cert = certificateRepository.findBySerialNumber(request.getIssuerCertificateSerialNum()).orElseThrow(() ->
                    new ResponseStatusException(HttpStatus.NOT_FOUND, "Issuing certificate not found."));

            Organization issuingOrg = cert.getOrganization();

            String decryptedKey = keyManagementService.decryptPrivateKey(cert.getEncryptedPrivateKey(), issuingOrg);
            byte[] issuerKeyBytes = Base64.getDecoder().decode(decryptedKey);
            PKCS8EncodedKeySpec issuerSpec = new PKCS8EncodedKeySpec(issuerKeyBytes);
            return keyFactory.generatePrivate(issuerSpec);
        } else if (request.getType() == CertificateType.ROOT) {
            byte[] keyBytes = Base64.getDecoder().decode(request.getSubjectPrivateKeyBase64());
            PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(keyBytes);
            return keyFactory.generatePrivate(spec);
        } else {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Certificate type null or unrecognized.");
        }
    }

    private String buildCertPem(CertificateCreationDTO request, Certificate issuer, PrivateKey signingKey, BigInteger serialNumber)
            throws NoSuchAlgorithmException, IOException, OperatorCreationException {
        X500Name issuerX500Name = issuer != null ? issuer.getX500Name() : null;

        X500NameBuilder builder = new X500NameBuilder(BCStyle.INSTANCE);
        Predicate<String> isBlankOrNull = str -> str == null || str.isBlank();

        if (!isBlankOrNull.test(request.getCommonName())) builder.addRDN(BCStyle.CN, request.getCommonName());
        if (!isBlankOrNull.test(request.getOrganizationName())) builder.addRDN(BCStyle.O, request.getOrganizationName());
        if (!isBlankOrNull.test(request.getOrganizationUnit())) builder.addRDN(BCStyle.OU, request.getOrganizationUnit());
        if (!isBlankOrNull.test(request.getLocality())) builder.addRDN(BCStyle.L, request.getLocality());
        if (!isBlankOrNull.test(request.getState())) builder.addRDN(BCStyle.ST, request.getState());
        if (!isBlankOrNull.test(request.getCountry())) builder.addRDN(BCStyle.C, request.getCountry());
        if (!isBlankOrNull.test(request.getEmail()))  builder.addRDN(BCStyle.E, request.getEmail());
        if (!isBlankOrNull.test(request.getSurname()))  builder.addRDN(BCStyle.SURNAME, request.getSurname());
        if (!isBlankOrNull.test(request.getGivenName()))  builder.addRDN(BCStyle.GIVENNAME, request.getGivenName());
        X500Name name = builder.build();

        PublicKey publicKey;
        try {
            byte[] keyBytes = Base64.getDecoder().decode(request.getSubjectPublicKeyBase64());
            X509EncodedKeySpec spec = new X509EncodedKeySpec(keyBytes);
            publicKey = KeyFactory.getInstance("RSA").generatePublic(spec);
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_CONTENT, "Failed to parse public key", e);
        }

        X509v3CertificateBuilder certBuilder;
        if(issuerX500Name != null) {
            certBuilder = new JcaX509v3CertificateBuilder(
                    issuerX500Name,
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

        // SSANs
        if (!request.getSubjectAlternativeNames().isEmpty()) {
            GeneralName[] generalNames = request.getSubjectAlternativeNames().stream()
                    .map(san -> switch (san.getType()) {
                        case DNS   -> new GeneralName(GeneralName.dNSName, san.getValue());
                        case IP    -> new GeneralName(GeneralName.iPAddress, san.getValue());
                        case EMAIL -> new GeneralName(GeneralName.rfc822Name, san.getValue());
                        case URI   -> new GeneralName(GeneralName.uniformResourceIdentifier, san.getValue());
                    })
                    .toArray(GeneralName[]::new);

            certBuilder.addExtension(Extension.subjectAlternativeName, false,
                    new GeneralNames(generalNames));
        }

        // Extended Key Usage
        if (!request.getExtendedKeyUsages().isEmpty()) {
            KeyPurposeId[] purposes = request.getExtendedKeyUsages().stream()
                    .map(eku -> switch (eku) {
                        case "serverAuth" -> KeyPurposeId.id_kp_serverAuth;
                        case "clientAuth" -> KeyPurposeId.id_kp_clientAuth;
                        case "codeSigning" -> KeyPurposeId.id_kp_codeSigning;
                        case "emailProtection" -> KeyPurposeId.id_kp_emailProtection;
                        case "timeStamping" -> KeyPurposeId.id_kp_timeStamping;
                        case "ocspSigning" -> KeyPurposeId.id_kp_OCSPSigning;
                        default -> throw new ResponseStatusException(
                                HttpStatus.BAD_REQUEST, "Unrecognized EKU " + eku);
                    })
                    .toArray(KeyPurposeId[]::new);

            certBuilder.addExtension(Extension.extendedKeyUsage, false,
                    new ExtendedKeyUsage(purposes));
        }

        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSAEncryption")
                .setProvider("BC")
                .build(signingKey);

        X509CertificateHolder certHolder = certBuilder.build(signer);

        StringWriter sw = new StringWriter();
        try (JcaPEMWriter writer = new JcaPEMWriter(sw)) {
            writer.writeObject(certHolder);
        }
        return sw.toString();
    }

    private Certificate buildCertificateEntity(CertificateCreationDTO request,
                                               String pemCert,
                                               BigInteger serialNumber,
                                               Certificate issuer,
                                               User user,
                                               Organization org,
                                               String encryptedPrivateKey) {
        Certificate entity = new Certificate();
        entity.setCommonName(request.getCommonName());
        entity.setOrganizationName(request.getOrganizationName());
        entity.setOrganizationUnit(request.getOrganizationUnit());
        entity.setLocality(request.getLocality());
        entity.setState(request.getState());
        entity.setCountry(request.getCountry());
        entity.setValidFrom(request.getValidFrom());
        entity.setValidTo(request.getValidTo());
        entity.setType(request.getType());
        entity.setStatus(CertificateStatus.ACTIVE);
        entity.setSerialNumber(serialNumber.toString(16).toUpperCase());
        entity.setIssuer(issuer);
        entity.setCertificateData(pemCert);
        entity.setEncryptedPrivateKey(encryptedPrivateKey);

        entity.setUser(user);
        entity.setOrganization(org);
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
        dto.setCertificateData(cert.getCertificateData());
        return dto;
    }

    public List<AvailableIssuerDTO> getAvailableCaIssuers(Authentication auth) {
        User user = userRepository.findByEmail(auth.getName())
                .orElseThrow(() -> new ResponseStatusException(
                        HttpStatus.NOT_FOUND, "User not found."));

        if (user.getRole() != UserRole.CA) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Only CA users can access this resource.");
        }

        String organizationName = user.getOrganization();

        return certificateRepository.findAll().stream()
                .filter(cert -> cert.getOrganization() != null)
                .filter(cert -> organizationName.equals(cert.getOrganization().getName()))
                .filter(cert -> cert.getStatus() == CertificateStatus.ACTIVE)
                .filter(cert -> cert.getType() == CertificateType.ROOT || cert.getType() == CertificateType.INTERMEDIATE)
                .filter(cert -> cert.getValidFrom().isBefore(LocalDateTime.now()) || cert.getValidFrom().isEqual(LocalDateTime.now()))
                .filter(cert -> cert.getValidTo().isAfter(LocalDateTime.now()))
                .map(cert -> new AvailableIssuerDTO(
                        cert.getSerialNumber(),
                        cert.getCommonName(),
                        cert.getType().name(),
                        cert.getOrganization().getName()
                ))
                .toList();
    }
    @Override
    @Transactional(readOnly = true)
    public ResponseEntity<byte[]> downloadCertificate(Long id, String format, Authentication auth) {
        Certificate cert = getAuthorizedCertificate(id, auth);

        try {
            if ("cer".equalsIgnoreCase(format)) {
                X509Certificate x509 = parsePemCertificate(cert.getCertificateData());
                byte[] der = x509.getEncoded();

                return ResponseEntity.ok()
                        .header(HttpHeaders.CONTENT_DISPOSITION,
                                "attachment; filename=certificate-" + cert.getSerialNumber() + ".cer")
                        .contentType(MediaType.APPLICATION_OCTET_STREAM)
                        .body(der);
            }

            return ResponseEntity.ok()
                    .header(HttpHeaders.CONTENT_DISPOSITION,
                            "attachment; filename=certificate-" + cert.getSerialNumber() + ".pem")
                    .contentType(MediaType.APPLICATION_OCTET_STREAM)
                    .body(cert.getCertificateData().getBytes(StandardCharsets.UTF_8));

        } catch (CertificateEncodingException e) {
            throw new ResponseStatusException(
                    HttpStatus.INTERNAL_SERVER_ERROR,
                    "Failed to export certificate.",
                    e
            );
        }
    }

    @Override
    @Transactional(readOnly = true)
    public ResponseEntity<byte[]> downloadKeystore(Long id, String password, Authentication auth) {
        Certificate cert = getAuthorizedCertificate(id, auth);

        if (password == null || password.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Keystore password is required.");
        }

        if (cert.getEncryptedPrivateKey() == null || cert.getOrganization() == null) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "Private key is not available for this certificate."
            );
        }

        try {
            String decryptedKeyBase64 = keyManagementService.decryptPrivateKey(
                    cert.getEncryptedPrivateKey(),
                    cert.getOrganization()
            );

            byte[] keyBytes = Base64.getDecoder().decode(decryptedKeyBase64);
            PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(keyBytes);
            PrivateKey privateKey = KeyFactory.getInstance("RSA").generatePrivate(keySpec);

            java.security.cert.Certificate[] chain = buildCertificateChain(cert);

            KeyStore keyStore = KeyStore.getInstance("PKCS12");
            keyStore.load(null, null);
            keyStore.setKeyEntry(
                    cert.getSerialNumber(),
                    privateKey,
                    password.toCharArray(),
                    chain
            );

            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            keyStore.store(bos, password.toCharArray());

            return ResponseEntity.ok()
                    .header(HttpHeaders.CONTENT_DISPOSITION,
                            "attachment; filename=certificate-" + cert.getSerialNumber() + ".p12")
                    .contentType(MediaType.APPLICATION_OCTET_STREAM)
                    .body(bos.toByteArray());

        } catch (Exception e) {
            throw new ResponseStatusException(
                    HttpStatus.INTERNAL_SERVER_ERROR,
                    "Failed to export PKCS12 keystore.",
                    e
            );
        }
    }

    private Certificate getAuthorizedCertificate(Long id, Authentication auth) {
        User currentUser = userRepository.findByEmail(auth.getName())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "User not found."));

        Certificate cert = certificateRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Certificate not found."));

        switch (currentUser.getRole()) {
            case ADMIN:
                return cert;

            case CA:
                if (cert.getOrganization() == null ||
                        !currentUser.getOrganization().equals(cert.getOrganization().getName())) {
                    throw new ResponseStatusException(HttpStatus.FORBIDDEN, "You do not have access to this certificate.");
                }
                return cert;

            case USER:
                if (cert.getUser() == null || !cert.getUser().getId().equals(currentUser.getId())) {
                    throw new ResponseStatusException(HttpStatus.FORBIDDEN, "You do not have access to this certificate.");
                }
                return cert;

            default:
                throw new ResponseStatusException(HttpStatus.FORBIDDEN, "You do not have access to this certificate.");
        }
    }

    private X509Certificate parsePemCertificate(String pem) {
        try {
            CertificateFactory factory = CertificateFactory.getInstance("X.509");
            return (X509Certificate) factory.generateCertificate(
                    new ByteArrayInputStream(pem.getBytes(StandardCharsets.UTF_8))
            );
        } catch (CertificateException e) {
            throw new ResponseStatusException(
                    HttpStatus.INTERNAL_SERVER_ERROR,
                    "Failed to parse certificate.",
                    e
            );
        }
    }

    private java.security.cert.Certificate[] buildCertificateChain(Certificate certificate) {
        List<java.security.cert.Certificate> chain = new ArrayList<>();
        Certificate current = certificate;

        while (current != null) {
            chain.add(parsePemCertificate(current.getCertificateData()));
            current = current.getIssuer();
        }

        return chain.toArray(new java.security.cert.Certificate[0]);
    }
}