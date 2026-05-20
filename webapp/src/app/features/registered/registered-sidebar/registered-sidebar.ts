import { CommonModule } from '@angular/common';
import { Component, inject } from '@angular/core';
import { Router, RouterLink, UrlTree } from '@angular/router';
import {AuthService} from '../../../core/services/auth.service';
type Item = { label: string; route: string | UrlTree;};

@Component({
  selector: 'app-registered-sidebar',
  imports: [CommonModule, RouterLink],
  templateUrl: './registered-sidebar.html',
})
export class RegisteredSidebar {
  router = inject(Router)
  authService = inject(AuthService);
  items: Item[] = [];

  ngOnInit() {
    this.items = [
      { label: 'All Certificates', route: '/admin/all-certificates' },
      { label: 'Register CA', route: '/admin/register-ca' },
      { label: 'Create Organization', route: '/admin/create-organization' },
      { label: 'Create Certificate', route: '/admin/create-certificate' },
    ];
  }
  isActive(route: string | UrlTree) {
    const currentUrl = this.router.url;

    if (route instanceof UrlTree) {
      return this.router.serializeUrl(route) === currentUrl;
    }

    return route === currentUrl;
  }
  signOut() : void {
    this.authService.logout().subscribe({
      next: () => this.router.navigate(['/sign-in']),
      error: () => this.router.navigate(['/sign-in'])
    });
  }
}
