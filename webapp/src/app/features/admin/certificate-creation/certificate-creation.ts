import { CommonModule } from '@angular/common';
import { ChangeDetectorRef, Component, inject } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { HeaderComponent } from '../../shared/header.component';
import { Router, RouterLink } from '@angular/router';
import { CertificateService } from '../../../core/services/certificate.service';

export type CertificateType = 'ROOT' | 'INTERMEDIATE' | 'END_ENTITY';

export interface CertificateCreationDTO {
  commonName: string;
  organizationName: string;
  organizationUnit: string;
  locality: string;
  state: string;
  country: string;
  email: string;
  validFrom: string;
  validTo: string;
  type: CertificateType;
  subjectPrivateKeyBase64: string;
  subjectPublicKeyBase64: string;
  issuerCertificateId: number | null;
  userId: number | null;
  organizationId: number | null;
}

@Component({
  selector: 'app-certificate-creation',
  imports: [CommonModule, FormsModule, HeaderComponent, RouterLink],
  templateUrl: './certificate-creation.html'
})
export class AdminCertificateCreationComponent {
  commonName = '';
  organizationName = '';
  organizationUnit = '';
  locality = '';
  state = '';
  country = '';
  email = '';
  validFrom = '';
  validTo = '';
  type: CertificateType = 'END_ENTITY';
  subjectPublicKeyBase64 = '';
  subjectPrivateKeyBase64 = '';
  publicKeyFileName = '';
  privateKeyFileName = '';
  issuerCertificateId: number | null = null;
  userId: number | null = null;
  organizationId: number | null = null;

  certificateTypes: CertificateType[] = ['ROOT', 'INTERMEDIATE', 'END_ENTITY'];

  creationSuccess = false;
  creationError: string | null = null;
  isSubmitting = false;

  private router = inject(Router);
  private cdr = inject(ChangeDetectorRef);

  constructor(private certificateService: CertificateService) {}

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

  onSubmit() {
    this.isSubmitting = true;

    const req: CertificateCreationDTO = {
      commonName: this.commonName,
      organizationName: this.organizationName,
      organizationUnit: this.organizationUnit,
      locality: this.locality,
      state: this.state,
      country: this.country,
      email: this.email,
      validFrom: this.validFrom,
      validTo: this.validTo,
      type: this.type,
      subjectPrivateKeyBase64: this.subjectPrivateKeyBase64,
      subjectPublicKeyBase64: this.subjectPublicKeyBase64,
      issuerCertificateId: this.issuerCertificateId,
      userId: this.userId,
      organizationId: this.organizationId,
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
    this.router.navigate(['/certificates']);
  }
}