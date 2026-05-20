import { CommonModule } from "@angular/common";
import { ChangeDetectorRef, Component, inject, signal, ɵAcxChangeDetectionStrategy } from "@angular/core";
import { FormsModule } from "@angular/forms";
import { ActivatedRoute, Router, RouterModule } from "@angular/router";
import { AuthService } from "../../../core/services/auth.service";
import { ZxcvbnService } from "../../../core/services/zxcvbn.service";
import { Utils } from "../../../core/utils";

@Component({
  selector: 'app-reset-password',
  imports: [CommonModule, RouterModule, FormsModule],
  templateUrl: './reset-password.html',
})
export class ResetPasswordComponent {
    key_input = signal<boolean>(true);
    loading = signal<boolean>(false);
    success = signal<boolean>(false);
    error = signal<boolean>(false);
    challengeLoaded = signal<boolean>(false);
    passwordTouched = false;
    passwordDirty = false;

    privateKeyBase64 = signal<string>('');
    privateKeyFileName = signal<string>('');
    
    challenge: string = '';

    confirmPassword = '';

    errorMessage = '';
    email: string = '';

    private route = inject(ActivatedRoute);
    private router = inject(Router);
    private authService = inject(AuthService);
    readonly zxcvbn = inject(ZxcvbnService);

    ngOnInit() {
        this.email = this.route.snapshot.queryParams['email'];
    
        if (sessionStorage.getItem('passwordResetChallenge')){
            this.challenge = sessionStorage.getItem('passwordResetChallenge')!
        } else {
            this.error.set(true);
            this.loading.set(false);
            this.success.set(false);
            this.errorMessage = 'Failed to fetch the verification challenge. Please try again.';
        }
    }
    onPasswordChanged(value: string): void {
        this.passwordDirty = true;
        this.zxcvbn.onPasswordChanged(value);
    }

    async changePassword() {

        if(!this.challenge) return;

        this.key_input.set(false);
        this.loading.set(true);

        try {
            const challengeBytes = Utils.base64ToArrayBuffer(this.challenge);
            const keyBytes = Utils.base64ToArrayBuffer(this.privateKeyBase64());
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

                this.authService.changePassword(this.email, decryptedString, this.zxcvbn.currentPassword(), this.confirmPassword).subscribe({
                next: (response) => {
                    this.loading.set(false);
                    this.success.set(true);
                    this.error.set(false);
                    setTimeout(() => this.router.navigate(['/sign-in']), 2000);
            },
            error: (err) => {
                this.key_input.set(true);
                this.error.set(true);
                this.loading.set(false);
                this.success.set(false);
                this.errorMessage = err.error?.message || 'Password change failed. Please try again.';
                }
            });
        } catch (err : any) {
            this.key_input.set(true);
            this.error.set(true);
            this.loading.set(false);
            this.success.set(false);
            this.errorMessage = err.message || 'Password change failed. Please try again.';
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