import { CommonModule } from '@angular/common';
import {ChangeDetectorRef, Component, inject, OnInit} from '@angular/core';
import { FormsModule } from '@angular/forms';
import { HeaderComponent } from '../../shared/header.component';
import { Router, RouterLink } from '@angular/router';
import { CertificateService } from '../../../core/services/certificate.service';
import {CertificateCreationDTO} from '../../admin/certificate-creation/certificate-creation';
import {AuthService} from '../../../core/services/auth.service';

export type CertificateType = 'INTERMEDIATE' | 'END_ENTITY';
export type SanType = 'DNS' | 'IP' | 'EMAIL' | 'URI';

export interface SanEntry {
  type: SanType;
  value: string;
}
export interface AvailableIssuerDTO {
  serialNumber: string;
  commonName: string;
  type: 'ROOT' | 'INTERMEDIATE';
  organizationName: string;
}

export interface CurrentUserDTO {
  email: string;
  role: string;
  organization: string;
}
@Component({
  selector: 'app-ca-certificate-creation',
  imports: [CommonModule, FormsModule, RouterLink],
  templateUrl: './ca-certificate-creation.html'
})
export class CaCertificateCreationComponent implements OnInit {
  // System
  userEmail = '';

  // DN fields
  commonName = '';
  organizationName = '';
  organizationUnit = '';
  locality = '';
  state = '';
  country = '';
  email = '';
  surname = '';
  givenName = '';
  // Validity
  validFrom = '';
  validTo = '';
  // Type & hierarchy
  type: CertificateType = 'END_ENTITY';
  issuerCertificateSerialNum: string | null = null;
  // Keys
  subjectPublicKeyBase64 = '';
  subjectPrivateKeyBase64 = '';
  publicKeyFileName = '';
  privateKeyFileName = '';
  // Extensions
  sans: SanEntry[] = [];
  extendedKeyUsages: string[] = [];


  // CRL
  crlSignerSerialNumber: string | null = null;
  availableCrlSignerSerials: string[] = [];


  certificateTypes: CertificateType[] = ['INTERMEDIATE', 'END_ENTITY'];
  sanTypes: SanType[] = ['DNS', 'IP', 'EMAIL', 'URI'];
  availableIssuers: AvailableIssuerDTO[] = [];
  currentUser: CurrentUserDTO | null = null;

  availableEKUs = [
    { value: 'serverAuth',      label: 'TLS Server Authentication' },
    { value: 'clientAuth',      label: 'TLS Client Authentication' },
    { value: 'codeSigning',     label: 'Code Signing' },
    { value: 'emailProtection', label: 'Email Protection (S/MIME)' },
    { value: 'timeStamping',    label: 'Time Stamping' },
    { value: 'ocspSigning',     label: 'OCSP Signing' },
  ];


  creationSuccess = false;
  creationError: string | null = null;
  isSubmitting = false;

  private router = inject(Router);
  private cdr = inject(ChangeDetectorRef);

  constructor(private certificateService: CertificateService, private authService: AuthService) {}

  ngOnInit(): void {
    this.loadCurrentUserAndSetup();
    this.loadAvailableCRLs();
  }

  private loadAvailableCRLs(): void {
    this.certificateService.getAvailableCrlSigners().subscribe({
      next: (signers: AvailableIssuerDTO[]) => {
        this.availableCrlSignerSerials = signers.map(((signer) => signer.serialNumber));

        this.cdr.detectChanges();
      },
      error: (err) => {
        console.error('Failed to load available CRL signers:', err);
      }
    });
  }

  loadCurrentUserAndSetup(): void {
    this.authService.getCurrentUser().subscribe({
      next: (user: CurrentUserDTO) => {
        this.currentUser = user;
        this.organizationName = user.organization;
        this.loadAvailableIssuers();
        this.cdr.detectChanges();
      },
      error: () => {
        this.creationError = 'Failed to load current user information.';
        this.cdr.detectChanges();
      }
    });
  }

  loadAvailableIssuers(): void {

    this.certificateService.getAvailableCaIssuers().subscribe({
      next: (issuers: AvailableIssuerDTO[]) => {
        this.availableIssuers = issuers;
        this.cdr.detectChanges();
      },
      error: () => {
        this.creationError = 'Failed to load available issuer certificates.';
        this.cdr.detectChanges();
      }
    });
  }

  addSan() {
    this.sans.push({ type: 'DNS', value: '' });
  }

  removeSan(index: number) {
    this.sans.splice(index, 1);
  }


  toggleEku(value: string) {
    const idx = this.extendedKeyUsages.indexOf(value);
    if (idx === -1) {
      this.extendedKeyUsages.push(value);
    } else {
      this.extendedKeyUsages.splice(idx, 1);
    }
  }

  isEkuSelected(value: string): boolean {
    return this.extendedKeyUsages.includes(value);
  }

  onTypeChange() {
    if (this.type === 'END_ENTITY') {
      this.subjectPrivateKeyBase64 = '';
      this.privateKeyFileName = '';
    }
  }

  onPublicFileSelected(event: Event) {
    const input = event.target as HTMLInputElement;
    if (!input.files?.length) return;

    const file = input.files[0];
    this.publicKeyFileName = file.name;

    const reader = new FileReader();
    reader.onload = () => {
      const result = reader.result as string;
      // Strip PEM headers/footers and whitespace
      this.subjectPublicKeyBase64 = result
        .replace(/-----BEGIN [^-]+-----|-----END [^-]+-----/g, '')
        .replace(/\s+/g, '');
      this.cdr.detectChanges();
    };
    reader.readAsText(file);
  }

  onPrivateFileSelected(event: Event) {
    const input = event.target as HTMLInputElement;
    if (!input.files?.length) return;

    const file = input.files[0];
    this.privateKeyFileName = file.name;

    const reader = new FileReader();
    reader.onload = () => {
      const result = reader.result as string;
      // Strip PEM headers/footers and whitespace
      this.subjectPrivateKeyBase64 = result
        .replace(/-----BEGIN [^-]+-----|-----END [^-]+-----/g, '')
        .replace(/\s+/g, '');
      this.cdr.detectChanges();
    };
    reader.readAsText(file);
  }

  get sansValid(): boolean {
    return this.sans.every(s => s.value.trim().length > 0);
  }

  get datesValid(): boolean {
    if (!this.validFrom || !this.validTo) return false;
    return new Date(this.validTo).getTime() > new Date(this.validFrom).getTime();
  }

  get issuerSelected(): boolean {
    return this.issuerCertificateSerialNum !== null;
  }

  get commonFieldsValid(): boolean {
    return this.commonName.trim().length > 0
      && this.organizationName.trim().length > 0
      && this.subjectPublicKeyBase64.length > 0
      && this.issuerSelected
      && this.datesValid
      && this.sansValid;
  }

  get formCanSubmit(): boolean {
    if (!this.commonFieldsValid) return false;

    if (this.type === 'INTERMEDIATE') {
      return this.subjectPrivateKeyBase64.length > 0;
    }

    return true;
  }

  onSubmit() {
    this.creationError = null;

    if (!this.formCanSubmit) {
      this.creationError = 'Please fill in all required fields correctly.';
      this.cdr.detectChanges();
      return;
    }

    this.isSubmitting = true;
    let issuerSerial : string | null = this.issuerCertificateSerialNum ? this.issuerCertificateSerialNum.toUpperCase().replaceAll(":", "").trim() : null;

    let crlSignerSerial: string | null = this.crlSignerSerialNumber
    ? this.crlSignerSerialNumber.toUpperCase().replaceAll(":", "").trim()
    : null;

    const req: CertificateCreationDTO = {
      commonName: this.commonName,
      userEmail: this.userEmail,
      organizationName: this.organizationName,
      organizationUnit: this.organizationUnit,
      locality: this.locality,
      state: this.state,
      country: this.country,
      email: this.email,
      surname: this.surname,
      givenName: this.givenName,
      validFrom: this.validFrom,
      validTo: this.validTo,
      type: this.type,
      issuerCertificateSerialNum: issuerSerial,
      crlSignerSerialNumber: crlSignerSerial,
      subjectPrivateKeyBase64: this.subjectPrivateKeyBase64,
      subjectPublicKeyBase64: this.subjectPublicKeyBase64,
      subjectAlternativeNames: this.sans.filter(s => s.value.trim().length > 0),
      extendedKeyUsages: this.extendedKeyUsages,

    };

    this.certificateService.createCertificate(req).subscribe({
      next: () => {
        this.isSubmitting = false;
        this.creationSuccess = true;
        this.cdr.detectChanges();
      },
      error: (err) => {
        this.isSubmitting = false;
        this.creationError = err.error?.message || 'Certificate creation failed. Please try again.';
        this.cdr.detectChanges();
      }
    });
  }

  closeSuccessPopup() {
    this.creationSuccess = false;
    this.router.navigate(['/ca/org-certificates']);
  }
}
