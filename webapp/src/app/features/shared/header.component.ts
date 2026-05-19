import { ChangeDetectorRef, Component, Input, signal } from '@angular/core';
import { CommonModule, NgOptimizedImage } from '@angular/common';
import {Router, RouterLink} from '@angular/router';
import { Subscription } from 'rxjs';
import {AuthService} from '../../core/services/auth.service';

@Component({
  selector: 'app-header',
  standalone: true,
  imports: [CommonModule, RouterLink],
  template: `
    <header class="w-full bg-app-dark">
      <div class="flex items-center justify-between h-23.5 px-6 md:px-8">
        <!-- Logo Section -->
        <div class="flex items-center gap-2.5 cursor-pointer"
             (click)="onLogoClick()">
          <div class="text-2xl md:text-4xl font-semibold">
            <span class="font-semibold text-white">PKI</span>
          </div>
        </div>
        @if(showAuthButtons) {
          <div class="flex items-center gap-2 md:gap-3">
            <button class="px-8 md:px-6 py-8 md:py-2.5 rounded-lg border-2 md:border-3 bg-app-dark border-app-accent text-app-accent text-sm md:text-base font-normal hover:bg-app-accent hover:text-app-dark transition-colors" routerLink="/sign-in">
              Sign In
            </button>
            <button class="px-8 md:px-6 py-8 md:py-2.5 rounded-lg border-2 md:border-3 bg-app-accent border-app-dark text-app-dark text-sm md:text-base font-normal hover:bg-app-accent-dark hover:text-app-accent transition-colors" routerLink="/register">
              Register
            </button>
          </div>
        }
      </div>
    </header>
  `,
  styles: []
})
export class HeaderComponent {
  @Input() showAuthButtons: boolean = true;

  constructor(private router: Router, private authService: AuthService) {}

  onLogoClick(): void {
    this.authService.logout().subscribe({
      next: () => this.router.navigate(['/sign-in']),
      error: () => this.router.navigate(['/sign-in'])
    });
  }
}
