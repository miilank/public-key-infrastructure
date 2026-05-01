import { ChangeDetectorRef, Component, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { CertificateService, CertificateDTO } from '../../../core/services/certificate.service'
import {HeaderComponent} from '../../shared/header.component';

@Component({
  selector: 'app-ca-certificate-list',
  standalone: true,
  imports: [CommonModule, HeaderComponent],
  templateUrl: './ca-certificate-list.component.html'
})
export class CaCertificateListComponent implements OnInit {
  certificates: CertificateDTO[] = [];
  isLoading = true;
  error: string | null = null;
  selectedCert: CertificateDTO | null = null;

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
}
