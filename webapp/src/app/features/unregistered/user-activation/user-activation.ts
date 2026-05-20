import { CommonModule } from '@angular/common';
import { Component, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { ActivatedRoute, Router, RouterModule } from '@angular/router';
import { AuthService } from '../../../core/services/auth.service';
import { Utils } from '../../../core/utils';

@Component({
  selector: 'app-user-activation',
  imports: [CommonModule, RouterModule, FormsModule],
  templateUrl: './user-activation.html',
})
export class UserActivationComponent {
  key_input = signal<boolean>(true);
  loading = signal<boolean>(false);
  success = signal<boolean>(false);
  error = signal<boolean>(false);
  challengeLoaded = signal<boolean>(false);
  challenge: string = '';

  errorMessage = '';
  token: string = '';

  privateKeyBase64 = signal<string>('');
  privateKeyFileName = signal<string>('');

  private route = inject(ActivatedRoute);
  private router = inject(Router);
  private authService = inject(AuthService);

  ngOnInit() {
    this.token = this.route.snapshot.queryParams['token'];

    this.authService.getChallenge(this.token).subscribe({
      next: (response) => {
        this.challengeLoaded.set(true);
        this.error.set(false);
        this.challenge = response.challenge;
      },
      error: (err) => {
          this.error.set(true);
          this.loading.set(false);
          this.success.set(false);
          this.errorMessage = err.error?.message || 'Failed to fetch the verification challenge. Please try again.';
       }
    });
  }

  async activateAccount() {

    if(!this.challenge) return;

    this.loading.set(true);

    try {
      const cleanedKey = this.privateKeyBase64().replace(/-----BEGIN PRIVATE KEY-----/g, "").replace(/-----END PRIVATE KEY-----/g, "").replace(/\s+/g, "").trim();

      const challengeBytes = Utils.base64ToArrayBuffer(this.challenge);
      const keyBytes = Utils.base64ToArrayBuffer(cleanedKey);
      const cryptoKey : CryptoKey = await crypto.subtle.importKey(
        "pkcs8",
        keyBytes,
        {
        name: "RSA-OAEP",
        hash: "SHA-256",
        },
        false,
        ["decrypt"]);

        const decryptedBytes : ArrayBuffer = await crypto.subtle.decrypt(
          { name: "RSA-OAEP" },
          cryptoKey,
          challengeBytes
        );
        const decryptedString = new TextDecoder("utf-8").decode(decryptedBytes);

        this.authService.activateAccount(this.token, decryptedString).subscribe({
          next: (response) => {
              this.loading.set(false);
              this.success.set(true);
              this.error.set(false);
              setTimeout(() => this.router.navigate(['/sign-in']), 2000);
          },
          error: (err) => {
            this.error.set(true);
            this.loading.set(false);
            this.success.set(false);
            this.errorMessage = err.error?.message || 'Activation failed. Please try again.';
            }
        });
      } catch (err : any) {
        this.error.set(true);
        this.loading.set(false);
        this.success.set(false);
        this.errorMessage = err.message || 'Activation failed. Please try again.';
      }
    }

  onPrivateFileSelected(event: Event) {
    const input = event.target as HTMLInputElement;
    if (!input.files?.length) return;

    const file = input.files[0];
    this.privateKeyFileName.set(file.name);

    const reader = new FileReader();
    reader.onload = () => {
    const result = reader.result as string;
    // Strip PEM headers/footers and whitespace
    this.privateKeyBase64.set(result
        .replace(/-----BEGIN [^-]+-----|-----END [^-]+-----/g, '')
        .replace(/\s+/g, ''));
    };
    reader.readAsText(file);
  } 
}
