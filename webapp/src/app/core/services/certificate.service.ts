import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable } from 'rxjs';
import { ConfigService } from './config.service';
import { CertificateCreationDTO } from '../../features/admin/certificate-creation/certificate-creation';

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

  getAllCertificates() {
    return this.http.get<CertificateDTO[]>(`${this.config.baseUrl}/certificates/all`);
  }

  getOrganizationCertificates(){
    return this.http.get<CertificateDTO[]>(`${this.config.baseUrl}/certificates/organization`);
  }

  getAvailableCaIssuers() {
    return this.http.get<any[]>(`${this.config.baseUrl}/certificates/available-ca-issuers`);
  }
}
