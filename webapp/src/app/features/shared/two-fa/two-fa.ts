import {Component, inject, OnInit, ChangeDetectorRef, OnDestroy} from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { AuthService, TwoFactorSetupResponse } from '../../../core/services/auth.service';

@Component({
  selector: 'app-two-fa',
  standalone: true,
  imports: [CommonModule, FormsModule],
  templateUrl: './two-fa.html'
})
export class TwoFaComponent implements OnInit, OnDestroy {
  ngOnDestroy(): void {
    this.errorMessage = null;
    this.successMessage = null;
  }
  private authService = inject(AuthService);
  private cdr = inject(ChangeDetectorRef);

  twoFactorEnabled = false;
  showSetupModal = false;
  qrCodeUrl: string | null = null;
  setupSecret: string | null = null;
  setupTotpCode = '';
  showDisableModal = false;
  disableTotpCode = '';

  successMessage: string | null = null;
  errorMessage: string | null = null;

  ngOnInit() {
    this.authService.getCurrentUser().subscribe({
      next: (user) => {
        this.twoFactorEnabled = user.twoFactorEnabled ?? false;
        this.cdr.detectChanges();
      }
    });
  }

  startSetup2fa() {
    this.authService.setup2fa().subscribe({
      next: (res: TwoFactorSetupResponse) => {
        this.qrCodeUrl = res.qrCodeUrl;
        this.setupSecret = res.secret;
        this.showSetupModal = true;
        this.cdr.detectChanges();
      },
      error: (err) => {
        this.errorMessage = err.error?.message || 'Failed to start 2FA setup.';
        this.cdr.detectChanges();
      }
    });
  }

  confirmEnable2fa() {
    this.successMessage = null;
    this.errorMessage = null;
    this.authService.enable2fa(this.setupTotpCode).subscribe({
      next: () => {
        this.twoFactorEnabled = true;
        this.showSetupModal = false;
        this.setupTotpCode = '';
        this.successMessage = 'Two-factor authentication enabled successfully.';
        this.cdr.detectChanges();
      },
      error: (err) => {
        this.errorMessage = err.error?.message || 'Invalid code. Please try again.';
        this.cdr.detectChanges();
      }
    });
  }

  confirmDisable2fa() {
    this.successMessage = null;
    this.errorMessage = null;
    this.authService.disable2fa(this.disableTotpCode).subscribe({
      next: () => {
        this.twoFactorEnabled = false;
        this.showDisableModal = false;
        this.disableTotpCode = '';
        this.successMessage = 'Two-factor authentication disabled.';
        this.cdr.detectChanges();
      },
      error: (err) => {
        this.errorMessage = err.error?.message || 'Invalid code. Please try again.';
        this.cdr.detectChanges();
      }
    });
  }

  openDisableModal() {
    this.errorMessage = null;
    this.successMessage = null;
    this.disableTotpCode = '';
    this.showDisableModal = true;
  }
}
