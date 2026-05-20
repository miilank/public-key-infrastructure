import { CommonModule } from '@angular/common';
import { ChangeDetectorRef, Component, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { HeaderComponent } from '../../shared/header.component';
import { AuthService } from '../../../core/services/auth.service';
import { Router, RouterLink } from '@angular/router';
import { ZxcvbnService } from '../../../core/services/zxcvbn.service';

export interface RegisterRequestDto {
  email: string;
  password: string;
  confirmPassword: string;
  firstName: string;
  lastName: string;
  organization: string;
  publicKey: string;
}

@Component({
  selector: 'app-register',
  imports: [CommonModule, FormsModule, HeaderComponent, RouterLink],
  templateUrl: './registration.html',
})
export class RegistrationComponent {
  firstName = '';
  lastName = '';
  email = '';
  organization = '';

  publicKeyBase64 = signal<string>('');
  publicKeyFileName = signal<string>('');

  confirmPassword = '';

  passwordDirty = false;
  passwordTouched = false;

  registrationSuccess = false;
  registrationError: string | null = null;
  isSubmitting = false;

  readonly zxcvbn = inject(ZxcvbnService);

  private readonly router = inject(Router);
  private readonly cdr = inject(ChangeDetectorRef);

  constructor(public authService: AuthService) {}

  onPasswordChanged(value: string): void {
    this.zxcvbn.onPasswordChanged(value);
  }

  onSubmit(): void {
    this.isSubmitting = true;

    const req: RegisterRequestDto = {
      email: this.email,
      password: this.zxcvbn.currentPassword(),
      confirmPassword: this.confirmPassword,
      firstName: this.firstName,
      lastName: this.lastName,
      organization: this.organization,
      publicKey: this.publicKeyBase64(),
    };

    this.authService.register(req).subscribe({
      next: () => {
        this.isSubmitting = false;
        this.registrationSuccess = true;
        this.cdr.detectChanges();
        console.log('Signup request sent successfully!');
      },
      error: (err) => {
        this.isSubmitting = false;
        this.registrationError = err.error?.message || 'Registration failed. Please try again.';
        this.cdr.detectChanges();
        console.error('Signup failed', err);
      },
    });
  }

  closeSuccessPopup(): void {
    this.registrationSuccess = false;
    this.router.navigate(['/signin']);
  }

  onPublicFileSelected(event: Event) {
    const input = event.target as HTMLInputElement;
    if (!input.files?.length) return;

    const file = input.files[0];
    this.publicKeyFileName.set(file.name);

    const reader = new FileReader();
    reader.onload = () => {
    const result = reader.result as string;
    // Strip PEM headers/footers and whitespace
    this.publicKeyBase64.set(result
        .replace(/-----BEGIN [^-]+-----|-----END [^-]+-----/g, '')
        .replace(/\s+/g, ''));
    };
    reader.readAsText(file);
  }
}