import { CommonModule } from '@angular/common';
import { ChangeDetectorRef, Component, inject, OnInit } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Router, RouterLink } from '@angular/router';
import {
  CertificateService,
  CsrCertificateRequestDTO,
  UserAvailableIssuerDTO
} from '../../../core/services/certificate.service';

@Component({
  selector: 'app-csr-upload',
  standalone: true,
  imports: [CommonModule, FormsModule, RouterLink],
  templateUrl: './csr-upload.html'
})
export class CsrUploadComponent implements OnInit {
  csrPem = '';
  csrFileName = '';
  issuerSerialNumber = '';
  validFrom = '';
  validTo = '';

  issuers: UserAvailableIssuerDTO[] = [];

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

  onCsrFileSelected(event: Event): void {
    const input = event.target as HTMLInputElement;
    if (!input.files?.length) return;
    const file = input.files[0];
    this.csrFileName = file.name;
    const reader = new FileReader();
    reader.onload = () => {
      this.csrPem = (reader.result as string).trim();
      this.cdr.detectChanges();
    };
    reader.readAsText(file);
  }

  get canSubmit(): boolean {
    return this.csrPem.length > 0
      && this.issuerSerialNumber.length > 0
      && this.validFrom.length > 0
      && this.validTo.length > 0;
  }

  onSubmit(): void {
    if (!this.canSubmit) return;
    this.isSubmitting = true;
    this.error = null;

    const req: CsrCertificateRequestDTO = {
      csrPem: this.csrPem,
      issuerSerialNumber: this.issuerSerialNumber,
      validFrom: this.validFrom,
      validTo: this.validTo
    };

    this.certificateService.issueFromCsr(req).subscribe({
      next: () => { this.isSubmitting = false; this.success = true; this.cdr.detectChanges(); },
      error: (err) => {
        this.isSubmitting = false;
        this.error = err.error?.message || 'Failed to issue certificate from CSR.';
        this.cdr.detectChanges();
      }
    });
  }

  closeSuccess(): void {
    this.success = false;
    this.router.navigate(['/user/my-certificates']);
  }
}
