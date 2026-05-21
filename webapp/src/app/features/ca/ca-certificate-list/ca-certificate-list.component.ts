import {ChangeDetectorRef, Component, OnInit, signal} from '@angular/core';
import { CommonModule } from '@angular/common';
import { CertificateService, CertificateDTO } from '../../../core/services/certificate.service'
import {HeaderComponent} from '../../shared/header.component';
import {FormsModule} from '@angular/forms';

@Component({
  selector: 'app-ca-certificate-list',
  standalone: true,
  imports: [CommonModule, FormsModule, HeaderComponent],
  templateUrl: './ca-certificate-list.component.html'
})
export class CaCertificateListComponent implements OnInit {
  certificates: CertificateDTO[] = [];
  isLoading = true;
  error: string | null = null;
  selectedCert: CertificateDTO | null = null;
  pkcs12OpenId = signal<number | null>(null);
  pkcs12Password = signal('')
  pkcs12Error = '';

  constructor(private certificateService: CertificateService, private cdr: ChangeDetectorRef) {}

  ngOnInit(): void {
    this.certificateService.getOrganizationCertificates().subscribe({
      next: (data) => {
        this.certificates = data;
        this.isLoading = false;
        this.cdr.detectChanges();
      },
      error: (err) => {
        this.error = err.status === 403
          ? 'Access denied. CA role required.'
          : 'Failed to load organization certificates.';
        this.isLoading = false;
        this.cdr.detectChanges();
      }
    });
  }

  openCert(cert: CertificateDTO) {
    this.selectedCert = cert;
  }

  closeCert() {
    this.selectedCert = null;
  }

  formatCert(pem: string): string {
    return this.certificateService.formatCert(pem);
  }

  downloadCertificate(cert: CertificateDTO, format: 'pem' | 'cer'): void {
    this.certificateService.downloadCertificate(cert.id, format).subscribe({
      next: (blob) => this.saveBlob(blob, `certificate-${cert.serialNumber}.${format}`),
      error: () => this.error = `Failed to download ${format.toUpperCase()} file.`
    });
  }

  openPkcs12(certId: number): void {
    this.pkcs12OpenId.set(certId);
    this.pkcs12Password.set('');
    this.pkcs12Error = '';
  }

  cancelPkcs12(): void {
    this.pkcs12OpenId.set(null);
    this.pkcs12Password.set('');
    this.pkcs12Error = '';
  }

  downloadPkcs12(cert: CertificateDTO): void {
    const password = this.pkcs12Password().trim();

    if (!password) {
      this.pkcs12Error = 'Password is required.';
      return;
    }

    this.certificateService.downloadPkcs12(cert.id, password).subscribe({
      next: (blob) => {
        this.saveBlob(blob, `certificate-${cert.serialNumber}.p12`);
        this.cancelPkcs12();
      },
      error: () => this.pkcs12Error = 'Failed to download PKCS12 file.'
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
}
