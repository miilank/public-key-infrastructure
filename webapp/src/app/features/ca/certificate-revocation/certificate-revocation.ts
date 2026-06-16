import { CommonModule } from '@angular/common';
import { ChangeDetectorRef, Component, inject } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Router, RouterLink } from '@angular/router';
import { Observable } from 'rxjs';
import { CertificateDTO, CertificateService } from '../../../core/services/certificate.service';

export type CRLReason =
  | 'unspecified'
  | 'keyCompromise'
  | 'cACompromise'
  | 'affiliationChanged'
  | 'superseded'
  | 'cessationOfOperation'
  | 'certificateHold'
  | 'unknown'
  | 'removeFromCRL'
  | 'privilegeWithdrawn'
  | 'aACompromise';

export interface CertificateRevocationDTO {
  targetSerial: string;
  reason: CRLReason;
}

interface AvailableIssuerDTO {
  serialNumber: string;
  commonName: string;
  type: 'ROOT' | 'INTERMEDIATE';
  organizationName: string;
}

@Component({
  selector: 'app-certificate-revocation',
  standalone: true,
  imports: [CommonModule, FormsModule, RouterLink],
  templateUrl: './certificate-revocation.html'
})
export class CACertificateRevocationComponent {
  targetSerial = '';
  reason: CRLReason = 'unspecified';

  availableTargetSerials: string[] = [];

  revocationReasons: { value: CRLReason; label: string }[] = [
    { value: 'unspecified', label: 'Unspecified' },
    { value: 'keyCompromise', label: 'Key Compromise' },
    { value: 'cACompromise', label: 'CA Compromise' },
    { value: 'affiliationChanged', label: 'Affiliation Changed' },
    { value: 'superseded', label: 'Superseded' },
    { value: 'cessationOfOperation', label: 'Cessation of Operation' },
    { value: 'certificateHold', label: 'Certificate Hold' },
    { value: 'unknown', label: 'Unknown' },
    { value: 'removeFromCRL', label: 'Remove from CRL' },
    { value: 'privilegeWithdrawn', label: 'Privilege Withdrawn' },
    { value: 'aACompromise', label: 'AA Compromise' }
  ];

  revocationSuccess = false;
  revocationError: string | null = null;
  isSubmitting = false;

  private router = inject(Router);
  private certificateService = inject(CertificateService);
  private cdr = inject(ChangeDetectorRef);

  ngOnInit() : void {
    this.loadAvailableCertificates();
  }

  get formCanSubmit(): boolean {
    return this.targetSerial.trim().length > 0
      && !!this.reason
      && !this.isSubmitting;
  }

  onSubmit(): void {
    if (!this.formCanSubmit) {
      return;
    }

    this.isSubmitting = true;
    this.revocationError = null;

    const req: CertificateRevocationDTO = {
      targetSerial: this.normalizeSerial(this.targetSerial),
      reason: this.reason
    };

    this.certificateService.revokeCertificate(req).subscribe({
      next: () => {
        this.isSubmitting = false;
        this.revocationSuccess = true;
        this.cdr.detectChanges();
      },
      error: (err) => {
        this.isSubmitting = false;
        this.revocationError =
          err?.error?.message ||
          err?.message ||
          'Certificate revocation failed. Please try again.';
        this.cdr.detectChanges();
      }
    });
  }

  closeSuccessPopup(): void {
    this.revocationSuccess = false;
    this.router.navigate(['/ca/org-certificates']);
  }

  private normalizeSerial(serial: string): string {
    return serial
      .toUpperCase()
      .replaceAll(':', '')
      .trim();
  }

  loadAvailableCertificates(): void {
    this.certificateService.getOrganizationCertificates().subscribe({
      next: (issuers: CertificateDTO[]) => {
        this.availableTargetSerials = issuers.map((issuer => issuer.serialNumber));
        this.cdr.detectChanges()
      },
      error: () => {
        this.revocationError = 'Failed to load available certificates.';
        this.cdr.detectChanges()
      }
    });
  }
}
