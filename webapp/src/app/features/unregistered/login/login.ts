import { CommonModule } from '@angular/common';
import { ChangeDetectorRef, Component, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { HeaderComponent } from '../../shared/header.component';
import { AuthService } from '../../../core/services/auth.service';
import {Router, RouterLink} from '@angular/router';

export interface LoginRequestDto {
  email: string;
  password: string;
}

@Component({
  selector: 'app-login',
  imports: [CommonModule, FormsModule, HeaderComponent, RouterLink],
  templateUrl: './login.html'
})
export class LoginComponent {
  email = '';
  password = '';

  loginError: string | null = null;
  isSubmitting = false;
  isFetchingChallenge = false;

  private router = inject(Router);
  private cdr = inject(ChangeDetectorRef);

  constructor(public authService: AuthService) {}

  onSubmit() {
    this.isSubmitting = true;
    this.loginError = null;

    const req: LoginRequestDto = {
      email: this.email,
      password: this.password
    };

    this.authService.login(req).subscribe({
      next: () => {
        this.isSubmitting = false;
        this.cdr.detectChanges();
        const role = this.authService.getRole();
        if (role === 'ADMIN') {
          this.router.navigate(['/admin/all-certificates']);
        } else if (role === 'CA') {
          this.router.navigate(['/ca/create-certificate']);
        } else {
          this.router.navigate(['/my-certificates']);
        }
      },
      error: (err) => {
        this.isSubmitting = false;
        this.loginError = err.status === 403
          ? 'Account not activated. Please check your email.'
          : err.error?.message || 'Invalid email or password.';
        this.cdr.detectChanges();
      }
    });
  }

  changePassword() {
      this.isFetchingChallenge = true;
      this.loginError = null;

      this.authService.getPasswordChallenge(this.email).subscribe({
        next: (response) => {
          this.isFetchingChallenge = false;
          this.cdr.detectChanges();
          sessionStorage.setItem('passwordResetChallenge', response.challenge);   
          this.router.navigate(['/change-password'], {
            queryParams: { email : this.email }
          });
        },
        error: (err) => {
            this.isFetchingChallenge = false;
            this.loginError = err.status === 403
              ? 'Account not activated. Please check your email.'
              : err.error?.message || 'Failed to fetch verification challenge. Please try again later.';
            this.cdr.detectChanges();
          }
        });
    }
  }
