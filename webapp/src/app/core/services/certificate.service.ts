import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable } from 'rxjs';
import { ConfigService } from './config.service';
import { CertificateCreationDTO } from '../../features/admin/certificate-creation/certificate-creation';
import * as forge from 'node-forge';
import { CertificateRevocationDTO } from '../../features/admin/certificate-revocation/certificate-revocation';

export interface CertificateDTO {
  id: number;
  commonName: string;
  organizationName: string;
  organizationUnit: string;
  locality: string;
  state: string;
  country: string;
  email: string;
  validFrom: string;
  validTo: string;
  type: string;
  status: string;
  serialNumber: string;
  issuerCommonName: string;
  certificateData: string;
}

export interface CrlDTO {
  id: number,
  dateModified: Date,
  issuerName: string,
  issuerOrganization: string,
  issuerSerialNumber: string,
  CRLData: string,
}

export interface UserAvailableIssuerDTO {
  serialNumber: string;
  commonName: string;
  type: string;
  organizationName: string;
}

export interface CsrCertificateRequestDTO {
  csrPem: string;
  issuerSerialNumber: string;
  validFrom: string;
  validTo: string;
}

export interface SanEntryFE {
  type: 'DNS' | 'IP' | 'EMAIL' | 'URI';
  value: string;
}

export interface AutogenerateCertificateDTO {
  commonName: string;
  organizationName: string;
  organizationUnit: string;
  locality: string;
  state: string;
  country: string;
  email: string;
  surname: string;
  givenName: string;
  validFrom: string;
  validTo: string;
  issuerSerialNumber: string;
  keystorePassword: string;
  subjectAlternativeNames: SanEntryFE[];
  extendedKeyUsages: string[];
}

@Injectable({ providedIn: 'root' })
export class CertificateService {
  constructor(private http: HttpClient, private config: ConfigService) {}

  getMyCertificates(): Observable<CertificateDTO[]> {
    return this.http.get<CertificateDTO[]>(`${this.config.baseUrl}/certificates/my`);
  }

  createCertificate(req: CertificateCreationDTO) : Observable<Object> {
    return this.http.post(`${this.config.baseUrl}/certificates`, req);
  }

  revokeCertificate(req: CertificateRevocationDTO) : Observable<Object> {
    return this.http.put(`${this.config.baseUrl}/certificates/revoke`, req)
  }

  getAllCertificates() {
    return this.http.get<CertificateDTO[]>(`${this.config.baseUrl}/certificates/all`);
  }

  getOrganizationCertificates(){
    return this.http.get<CertificateDTO[]>(`${this.config.baseUrl}/certificates/organization`);
  }

  getAvailableCaIssuers() {
    return this.http.get<any[]>(`${this.config.baseUrl}/certificates/available-ca-issuers`);
  }

  getAvailableCrlSigners() {
    return this.http.get<any[]>(`${this.config.baseUrl}/certificates/available-crl-signers`);
  }

  downloadCertificate(id: number, format: 'pem' | 'cer'): Observable<Blob> {
    return this.http.get(`${this.config.baseUrl}/certificates/${id}/download?format=${format}`, {
      responseType: 'blob'
    });
  }

  downloadPkcs12(id: number, password: string): Observable<Blob> {
    return this.http.get(`${this.config.baseUrl}/certificates/${id}/download-keystore?password=${encodeURIComponent(password)}`, {
      responseType: 'blob'
    });
  }

  getAvailableCRLs(): Observable<CrlDTO[]> {
    return this.http.get<CrlDTO[]>(`${this.config.baseUrl}/crls/available-crls`)
  }

  getUserAvailableIssuers(): Observable<UserAvailableIssuerDTO[]> {
    return this.http.get<UserAvailableIssuerDTO[]>(`${this.config.baseUrl}/certificates/issuers`);
  }

  issueFromCsr(req: CsrCertificateRequestDTO): Observable<Object> {
    return this.http.post(`${this.config.baseUrl}/certificates/csr`, req);
  }

  autogenerate(req: AutogenerateCertificateDTO): Observable<Blob> {
    return this.http.post(`${this.config.baseUrl}/certificates/autogenerate`, req, {
      responseType: 'blob'
    });
  }

  formatCert(pem: string): string {
    try {
      // node-forge parsira PEM string i gradi interni objekat sertifikata
      // iz kojeg mozemo citati sva polja kao JavaScript properties
      const cert = forge.pki.certificateFromPem(pem);
      const lines: string[] = [];

      // Mapa OID-ova (Object Identifiers) na citljiva imena algoritama.
      // OID je globalno jedinstven numericki identifikator standarda/algoritma.
      // Ako OID nije u mapi, prikazujemo OID broj
      const algMap: Record<string, string> = {
        '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption',
        '1.2.840.113549.1.1.5':  'sha1WithRSAEncryption',
        '1.2.840.113549.1.1.4':  'md5WithRSAEncryption',
        '1.2.840.10045.4.3.2':   'ecdsa-with-SHA256',
      };

      // Pretvara forge-ov interni binarni string bajtova u hex sa dvotackama.
      // Npr. binarna vrijednost [0x0f, 0x1a] postaje "0f:1a"
      const toHexColon = (bytes: string): string => {
        const hex = forge.util.bytesToHex(bytes);
        return hex.match(/.{1,2}/g)!.join(':');
      };

      // Dugacki hex stringovi se ne mogu prikazati u jednom redu.
      // Ova funkcija ih lomi u redove od po 18 bajtova (openssl konvencija)
      // i dodaje razmake na pocetak svakog reda
      const wrapHex = (hexColon: string, indent: string): string => {
        const parts = hexColon.split(':');
        const rows: string[] = [];
        for (let i = 0; i < parts.length; i += 18) {
          rows.push(indent + parts.slice(i, i + 18).join(':'));
        }
        return rows.join('\n');
      };

      // Formatira JavaScript Date u openssl stil prikaza vremena
      const formatDate = (d: Date): string => {
        const months = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
        const pad = (n: number) => n.toString().padStart(2, '0');
        return `${months[d.getUTCMonth()]} ${d.getUTCDate().toString().padStart(2, ' ')} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())} ${d.getUTCFullYear()} GMT`;
      };

      // Distinguished Name (DN) je niz atributa koji identifikuju entitet.
      // Svaki atribut ima kratko ime (shortName) kao CN, O, OU, C, itd.
      // Rezultat je npr: "CN = google.com, O = Google LLC, C = US"
      const dnShort: Record<string, string> = { surname: 'SN', givenName: 'GN' };
      const formatDN = (attrs: any[]): string =>
        attrs.map((a: any) => `${a.shortName || dnShort[a.name] || a.name || a.type} = ${a.value}`).join(', ');

      // Uzimamo naziv algoritma potpisa iz mape, ili OID ako nije poznat
      const alg = algMap[cert.siginfo.algorithmOid] ?? cert.siginfo.algorithmOid;

      // Serijski broj je hex string koji forge cita direktno iz sertifikata.
      // Ako ima neparan broj karaktera, dodajemo vodecu nulu da svaka dva znaka
      // predstavljaju tacno jedan bajt. Zatim dodajemo dvotacke izmedju.
      let serial = cert.serialNumber;
      if (serial.length % 2 !== 0) serial = '0' + serial;
      const serialHex = serial.match(/.{1,2}/g)!.join(':');

      // ZAGLAVLJE
      lines.push('Certificate:');
      lines.push('    Data:');
      // X.509 v3 je trenutni standard; v1=1, v2=2, v3=3, ali se prikazuje kao 0x2 jer je zero-based
      lines.push('        Version: 3 (0x2)');
      lines.push('        Serial Number:');
      lines.push(`            ${serialHex}`);
      // Algoritam kojim je CA potpisao ovaj sertifikat
      lines.push(`        Signature Algorithm: ${alg}`);
      // Issuer = ko je potpisao sertifikat (CA)
      lines.push(`        Issuer: ${formatDN(cert.issuer.attributes)}`);
      lines.push('        Validity');
      lines.push(`            Not Before: ${formatDate(cert.validity.notBefore)}`);
      lines.push(`            Not After : ${formatDate(cert.validity.notAfter)}`);
      // Subject = kome je sertifikat izdan
      lines.push(`        Subject: ${formatDN(cert.subject.attributes)}`);

      // JAVNI KLJUC
      // Izvlacimo RSA javni kljuc iz sertifikata.
      // publicKeyToAsn1 ga pretvara u ASN.1 strukturu, toDer u binarne bajtove,
      // getBytes u forge-ov interni binarni string.
      const pubKey = cert.publicKey as forge.pki.rsa.PublicKey;
      const pubKeyDer = forge.asn1.toDer(forge.pki.publicKeyToAsn1(pubKey)).getBytes();
      const pubKeyHex = toHexColon(pubKeyDer);
      const bitLen = (pubKey as any).n?.bitLength?.() ?? 2048;
      lines.push('        Subject Public Key Info:');
      lines.push('            Public Key Algorithm: rsaEncryption');
      lines.push(`                Public-Key: (${bitLen} bit)`);
      lines.push('                Modulus:');
      // Modulus je glavna komponenta RSA kljuca - prikazujemo ga kao hex
      lines.push(wrapHex(pubKeyHex, '                    '));

      // EKSTENZIJE
      // X.509 v3 ekstenzije su dodatne informacije prilozene sertifikatu.
      // Svaka ima: ime/OID, critical flag, i vrijednost
      lines.push('        X509v3 extensions:');

      cert.extensions.forEach((ext: any) => {
        // "critical" znaci da aplikacija MORA razumjeti ovu ekstenziju.
        // Ako je ne razumije, mora odbiti sertifikat. Nekriticne moze ignorisati.
        const critical = ext.critical ? ' critical' : '';

        switch (ext.name) {

          case 'keyUsage': {
            // Definise za sta se smije koristiti privatni kljuc ovog sertifikata.
            // Npr. digitalSignature = potpisivanje, keyEncipherment = enkripcija kljuceva za TLS.
            lines.push(`            X509v3 Key Usage:${critical}`);
            const usageNames: Record<string, string> = {
              digitalSignature: 'Digital Signature',
              nonRepudiation:   'Non Repudiation',
              keyEncipherment:  'Key Encipherment',
              dataEncipherment: 'Data Encipherment',
              keyAgreement:     'Key Agreement',
              keyCertSign:      'Certificate Sign',
              cRLSign:          'CRL Sign',
            };
            // forge postavlja boolean property na ext objekat za svaki bit koji je ukljucen
            const used = Object.keys(usageNames).filter(k => ext[k]).map(k => usageNames[k]);
            lines.push(`                ${used.length > 0 ? used.join(', ') : '-'}`);
            break;
          }

          case 'extKeyUsage': {
            // Prosirena upotreba kljuca - preciznija od keyUsage.
            // Npr. serverAuth = TLS server, clientAuth = TLS klijent.
            lines.push(`            X509v3 Extended Key Usage:${critical}`);
            const ekuNames: Record<string, string> = {
              serverAuth:    'TLS Web Server Authentication',
              clientAuth:    'TLS Web Client Authentication',
              codeSigning:   'Code Signing',
              emailProtection: 'E-mail Protection',
              timeStamping:  'Time Stamping',
              OCSPSigning:     'OCSP Signing',
              '1.3.6.1.5.5.7.3.9':  'OCSP Signing',
              msCodeInd:     'Microsoft Individual Code Signing',
              msCodeCom:     'Microsoft Commercial Code Signing',
              msCTLSign:     'Microsoft Trust List Signing',
              msSGC:         'Microsoft Server Gated Crypto',
              nsSGC:         'Netscape Server Gated Crypto',
            };
            const ekus = [...new Set(Object.keys(ekuNames).filter(k => ext[k]).map(k => ekuNames[k]))];
            lines.push(`                ${ekus.length > 0 ? ekus.join(', ') : '-'}`);
            break;
          }

          case 'basicConstraints': {
            // da li je ovo CA sertifikat ili krajnji (end-entity).
            lines.push(`            X509v3 Basic Constraints:${critical}`);
            lines.push(`                CA:${ext.cA ? 'TRUE' : 'FALSE'}`);
            break;
          }

          case 'subjectKeyIdentifier': {
            // SKI je hash (otisak) javnog kljuca subjekta.
            // Koristi se za brzo pronalazenje sertifikata u lancanoj verifikaciji
            lines.push(`            X509v3 Subject Key Identifier:${critical}`);
            try {
              // forge ga cuva kao uppercase hex string koji samo trebamo formatirati
              const skiHex = (ext.subjectKeyIdentifier as string).toUpperCase().match(/.{1,2}/g)!.join(':');
              lines.push(`                ${skiHex}`);
            } catch {
              lines.push(`                -`);
            }
            break;
          }

          case 'authorityKeyIdentifier': {
            // AKI je hash javnog kljuca CA koji je potpisao ovaj sertifikat.
            // Browser/klijent ga koristi da pronadje odgovarajuci CA sertifikat u trust store-u
            // bez da mora provjeravati sve CA sertifikate redom.
            lines.push(`            X509v3 Authority Key Identifier:${critical}`);
            try {
              // forge cuva ovo kao ext.keyIdentifier (binarni string)
              if (ext.keyIdentifier) {
                const akiHex = forge.util.bytesToHex(ext.keyIdentifier).toUpperCase().match(/.{1,2}/g)!.join(':');
                lines.push(`                keyid:${akiHex}`);
              } else {
                lines.push(`                -`);
              }
            } catch {
              lines.push(`                -`);
            }
            break;
          }

          case 'subjectAltName': {
            // SAN lista svih alternativnih identiteta subjekta.
            // Tip 2 = DNS domen, tip 7 = IP adresa, tip 1 = email, tip 6 = URI.
            // Browser provjerava SAN listu (ne Subject CN) pri validaciji HTTPS sertifikata
            lines.push(`            X509v3 Subject Alternative Name:${critical}`);
            try {
              const altNames = (ext.altNames as any[]).map((n: any) => {
                if (n.type === 2) return `DNS:${n.value}`;
                if (n.type === 7) return `IP:${n.ip}`;
                if (n.type === 1) return `email:${n.value}`;
                if (n.type === 6) return `URI:${n.value}`;
                return n.value ?? '-';
              });
              lines.push(`                ${altNames.join(', ')}`);
            } catch {
              lines.push(`                -`);
            }
            break;
          }

          case 'authorityInfoAccess': {
            // AIA govori klijentima gdje mogu provjeriti status sertifikata (OCSP)
            // i gdje mogu preuzeti CA sertifikat (caIssuers).
            lines.push(`            Authority Information Access:${critical}`);
            try {
              // OID 1.3.6.1.5.5.7.48.1 = OCSP (Online Certificate Status Protocol)
              // OID 1.3.6.1.5.5.7.48.2 = CA Issuers (gdje se nalazi CA sertifikat)
              if (Array.isArray(ext.value)) {
                ext.value.forEach((entry: any) => {
                  const method = entry.accessMethod === '1.3.6.1.5.5.7.48.1' ? 'OCSP' :
                    entry.accessMethod === '1.3.6.1.5.5.7.48.2' ? 'CA Issuers' :
                      entry.accessMethod;
                  lines.push(`                ${method} - URI:${entry.accessLocation?.value ?? '-'}`);
                });
              } else {
                lines.push(`                -`);
              }
            } catch {
              lines.push(`                -`);
            }
            break;
          }

          case 'certificatePolicies': {
            // Politike sertifikata su OID-ovi koji opisuju pod kojim pravilima
            // i uslovima je sertifikat izdan (npr. da li je vlasnik provjeravan licno).
            lines.push(`            X509v3 Certificate Policies:${critical}`);
            try {
              if (Array.isArray(ext.policies)) {
                ext.policies.forEach((policy: any) => {
                  lines.push(`                Policy: ${policy.id}`);
                });
              } else {
                lines.push(`                -`);
              }
            } catch {
              lines.push(`                -`);
            }
            break;
          }

          case 'cRLDistributionPoints': {
            // CRL (Certificate Revocation List) Distribution Points su URL-ovi
            // sa kojih klijent moze preuzeti listu ponistenih sertifikata.
            lines.push(`            X509v3 CRL Distribution Points:${critical}`);
            try {
              if (Array.isArray(ext.cRLDistributionPoints)) {
                ext.cRLDistributionPoints.forEach((dp: any) => {
                  if (Array.isArray(dp.fullName)) {
                    lines.push(`                Full Name:`);
                    dp.fullName.forEach((name: any) => {
                      lines.push(`                  URI:${name.value ?? '-'}`);
                    });
                  }
                });
              } else {
                lines.push(`                -`);
              }
            } catch {
              lines.push(`                -`);
            }
            break;
          }

          default: {
            // Za sve ostale ekstenzije koje forge ne parsira posebno:
            // prikazujemo naziv ili OID ako postoji, a vrijednost stavljamo kao "-"
            // jer ne znamo kako je interpretirati bez specificnog parsera.
            const label = ext.name || ext.id || 'Unknown Extension';
            lines.push(`            ${label}:${critical}`);
            lines.push(`                -`);
            break;
          }
        }
      });

      // Digitalni potpis je rezultat enkripcije hash-a sertifikata privatnim kljucem CA-a.
      lines.push(`    Signature Algorithm: ${alg}`);
      const sigHex = toHexColon((cert as any).signature);
      lines.push(wrapHex(sigHex, '         '));

      return lines.join('\n');

    } catch (e) {
      // Ako parsiranje iz bilo kojeg razloga ne uspije,
      // vracamo sirovi PEM string kao fallback
      return pem;
    }
  }
}
