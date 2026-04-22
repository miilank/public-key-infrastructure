import { CommonModule } from '@angular/common';
import { ChangeDetectorRef, Component, inject } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { HeaderComponent } from "../../shared/header.component";
import { AuthService } from '../../../core/services/auth.service';
import { Router } from '@angular/router';
import {RegisterRequestDto} from '../../unregistered/registration/registration';

export interface CaRegisterRequestDto {
  email: string;
  firstName: string;
  lastName: string;
  organization: string;
  publicKey: string;
}


@Component({
  selector: 'app-ca-registration',
  imports: [CommonModule, FormsModule, HeaderComponent],
  templateUrl: './ca-registration.html',
})
export class CaRegistrationComponent {
firstName = '';
  lastName = '';
  email = '';
  organization = '';
  publicKey = '';
  password = '';
  confirmPassword = '';

  registrationSuccess = false;
  registrationError: string | null = null;
  isSubmitting = false;

  private router = inject(Router);
  private cdr = inject(ChangeDetectorRef);

  constructor(public authService : AuthService) {
  }

  onSubmit() {
    this.isSubmitting = true;

    let req: RegisterRequestDto = {
      email: this.email,
      password: this.password,
      confirmPassword: this.confirmPassword,
      firstName: this.firstName,
      lastName: this.lastName,
      organization: this.organization,
      publicKey: this.publicKey
    }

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
        }}
      )
  }

  closeSuccessPopup() {
    this.registrationSuccess = false;
    this.router.navigate(['/signin']);
  }
}
