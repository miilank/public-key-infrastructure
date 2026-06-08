import { CommonModule } from '@angular/common';
import { Component, inject } from '@angular/core';
import { Router, RouterLink, UrlTree } from '@angular/router';
import {AuthService} from '../../../core/services/auth.service';
type Item = { label: string; route: string | UrlTree;};

@Component({
  selector: 'app-ca-sidebar',
  imports: [CommonModule, RouterLink],
  templateUrl: './ca-sidebar.html',
})
export class CaSidebar {
  router = inject(Router)
  authService = inject(AuthService);
  items: Item[] = [];

  ngOnInit() {
    this.items = [
      { label: 'Organization Certificates', route: '/ca/org-certificates' },
      { label: 'Create Certificate', route: '/ca/create-certificate' },
      { label: 'Revoke Certificate', route: '/ca/revoke-certificate' },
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
