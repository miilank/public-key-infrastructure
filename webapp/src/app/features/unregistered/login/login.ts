import { CommonModule } from '@angular/common';
import { ChangeDetectorRef, Component, inject } from '@angular/core';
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
}
