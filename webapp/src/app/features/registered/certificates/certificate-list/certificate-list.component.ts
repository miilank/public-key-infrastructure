import {ChangeDetectorRef, Component, OnInit} from '@angular/core';
import { CommonModule } from '@angular/common';
import { CertificateService, CertificateDTO} from '../../../../core/services/certificate.service';
import { HeaderComponent} from '../../../shared/header.component';

@Component({
  selector: 'app-certificate-list',
  standalone: true,
  imports: [CommonModule, HeaderComponent],
  templateUrl: './certificate-list.component.html'
})
export class CertificateListComponent implements OnInit {
  certificates: CertificateDTO[] = [];
  isLoading = true;
  error: string | null = null;
  selectedCert: CertificateDTO | null = null;

  constructor(private certificateService: CertificateService, private cdr: ChangeDetectorRef) {}

  ngOnInit(): void {
    this.certificateService.getMyCertificates().subscribe({
      next: (data) => {
        this.certificates = data;
        this.isLoading = false;
        this.cdr.detectChanges();
      },
      error: (err) => {
        this.error = 'Failed to load certificates.';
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
