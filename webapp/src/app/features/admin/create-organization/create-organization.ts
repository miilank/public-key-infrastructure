import { ChangeDetectorRef, Component, inject } from '@angular/core';
import { HeaderComponent } from "../../shared/header.component";
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { Router } from '@angular/router';
import { HttpClient } from '@angular/common/http';
import { ConfigService } from '../../../core/services/config.service';

@Component({
  selector: 'app-create-organization',
  imports: [CommonModule, FormsModule, HeaderComponent],
  templateUrl: './create-organization.html',
})
export class CreateOrganizationComponent {
  registrationSuccess = false;
  registrationError: string | null = null;
  isSubmitting = false;

  private router = inject(Router);
  private cdr = inject(ChangeDetectorRef);
  private http = inject(HttpClient);
  private config = inject(ConfigService);

  orgName: string = '';
  
  onSubmit() {
    this.isSubmitting = true;

    this.http.post(this.config.createOrgUrl, {"name" : this.orgName}).subscribe({
        next: () => {
          this.isSubmitting = false;
          this.registrationSuccess = true;
          this.cdr.detectChanges();
          console.log('Organization created successfuly!');
        },
        error: (err) => {
          this.isSubmitting = false;
          this.registrationError = err.error?.message || 'Organization creation failed. Please try again.';
          this.cdr.detectChanges();
          console.error('Organization creation failed', err);
        }
      })
  }

  closeSuccessPopup() {
    this.registrationSuccess = false;
    this.router.navigate(['/admin/home']);
  }
}
