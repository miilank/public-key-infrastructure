import { CommonModule } from '@angular/common';
import { ChangeDetectorRef, Component, inject, OnInit } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Router, RouterLink } from '@angular/router';
import {
  CertificateService,
  AutogenerateCertificateDTO,
  SanEntryFE,
  UserAvailableIssuerDTO
} from '../../../core/services/certificate.service';

@Component({
  selector: 'app-autogenerate',
  standalone: true,
  imports: [CommonModule, FormsModule, RouterLink],
  templateUrl: './autogenerate.html'
})
export class AutogenerateComponent implements OnInit {
  commonName = '';
  organizationName = '';
  organizationUnit = '';
  locality = '';
  state = '';
  country = '';
  email = '';
  surname = '';
  givenName = '';
  validFrom = '';
  validTo = '';
  issuerSerialNumber = '';
  keystorePassword = '';

  sans: SanEntryFE[] = [];
  extendedKeyUsages: string[] = [];

  issuers: UserAvailableIssuerDTO[] = [];
  sanTypes: SanEntryFE['type'][] = ['DNS', 'IP', 'EMAIL', 'URI'];
  availableEKUs = [
    { value: 'serverAuth',      label: 'TLS Server Authentication' },
    { value: 'clientAuth',      label: 'TLS Client Authentication' },
    { value: 'codeSigning',     label: 'Code Signing' },
    { value: 'emailProtection', label: 'Email Protection (S/MIME)' },
    { value: 'timeStamping',    label: 'Time Stamping' },
    { value: 'ocspSigning',     label: 'OCSP Signing' },
  ];

  isSubmitting = false;
  success = false;
  error: string | null = null;

  private router = inject(Router);
  private cdr = inject(ChangeDetectorRef);

  constructor(private certificateService: CertificateService) {}

  ngOnInit(): void {
    this.certificateService.getUserAvailableIssuers().subscribe({
      next: (data) => { this.issuers = data; this.cdr.detectChanges(); },
      error: () => { this.error = 'Failed to load available CAs.'; this.cdr.detectChanges(); }
    });
  }

  addSan() { this.sans.push({ type: 'DNS', value: '' }); }
  removeSan(i: number) { this.sans.splice(i, 1); }
  toggleEku(v: string) {
    const idx = this.extendedKeyUsages.indexOf(v);
    if (idx === -1) this.extendedKeyUsages.push(v); else this.extendedKeyUsages.splice(idx, 1);
  }
  isEkuSelected(v: string) { return this.extendedKeyUsages.includes(v); }

  get canSubmit(): boolean {
    return this.commonName.trim().length > 0
      && this.issuerSerialNumber.length > 0
      && this.validFrom.length > 0
      && this.validTo.length > 0
      && this.keystorePassword.length > 0
      && this.sans.every(s => s.value.trim().length > 0);
  }

  onSubmit(): void {
    if (!this.canSubmit) return;
    this.isSubmitting = true;
    this.error = null;

    const req: AutogenerateCertificateDTO = {
      commonName: this.commonName,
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
      issuerSerialNumber: this.issuerSerialNumber,
      keystorePassword: this.keystorePassword,
      subjectAlternativeNames: this.sans.filter(s => s.value.trim().length > 0),
      extendedKeyUsages: this.extendedKeyUsages
    };

    this.certificateService.autogenerate(req).subscribe({
      next: (blob) => {
        this.saveBlob(blob, `certificate-${Date.now()}.p12`);
        this.isSubmitting = false;
        this.success = true;
        this.cdr.detectChanges();
      },
      error: async (err) => {
        this.isSubmitting = false;
        let msg = 'Failed to generate certificate.';
        if (err.error instanceof Blob) {
          try { const j = JSON.parse(await err.error.text()); msg = j.message || msg; } catch {}
        } else if (err.error?.message) {
          msg = err.error.message;
        }
        this.error = msg;
        this.cdr.detectChanges();
      }
    });
  }

  private saveBlob(blob: Blob, filename: string): void {
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    window.URL.revokeObjectURL(url);
  }

  closeSuccess(): void {
    this.success = false;
    this.router.navigate(['/user/my-certificates']);
  }
}
