import { computed, Injectable, signal } from '@angular/core';
import { zxcvbnAsync, zxcvbnOptions } from '@zxcvbn-ts/core';
import * as zxcvbnCommonPackage from '@zxcvbn-ts/language-common';
import * as zxcvbnEnPackage from '@zxcvbn-ts/language-en';
import { matcherPwnedFactory } from '@zxcvbn-ts/matcher-pwned';
import { debounceTime, from, map, Subject, switchMap, tap } from 'rxjs';

export type PasswordStrength = 'weak' | 'medium' | 'strong';

let zxcvbnConfigured = false;

function configureZxcvbn(): void {
  if (zxcvbnConfigured) return;

  zxcvbnOptions.setOptions({
    translations: zxcvbnEnPackage.translations,
    graphs: zxcvbnCommonPackage.adjacencyGraphs,
    dictionary: {
      ...zxcvbnCommonPackage.dictionary,
      ...zxcvbnEnPackage.dictionary,
    },
    maxLength: 128,
  });

  const matcherPwned = matcherPwnedFactory(fetch, zxcvbnOptions);
  zxcvbnOptions.addMatcher('pwned', matcherPwned);

  zxcvbnConfigured = true;
}

@Injectable({ providedIn: 'root' })
export class ZxcvbnService {
  readonly minPasswordLength = 15;
  readonly maxPasswordLength = 128;
  readonly commonPasswordMaxGuesses = 1000000;

  readonly currentPassword = signal('');

  readonly strength = signal<PasswordStrength | null>(null);
  readonly hint = signal('');
  readonly suggestions = signal<string[]>([]);
  readonly validationError = signal<string | null>(null);
  readonly isChecking = signal(false);
  readonly isAcceptable = signal(false);

  readonly strengthLabel = computed(() => {
    const s = this.strength();
    return s ? s.charAt(0).toUpperCase() + s.slice(1) : '';
  });

  private readonly passwordInput$ = new Subject<{ password: string }>();

  constructor() {
    configureZxcvbn();

    this.passwordInput$.pipe(
      debounceTime(400),
      tap(() => this.isChecking.set(true)),
      switchMap(({ password }) =>
        from(zxcvbnAsync(password)).pipe(
          map(result => ({ result, password }))
        )
      ),
    ).subscribe({
      next: ({ result, password }) => this.applyResult(password, result),
      error: () => {
        this.isChecking.set(false);
        this.isAcceptable.set(false);
        this.validationError.set('Could not verify password strength. Please try again.');
      },
    });
  }

  onPasswordChanged(value: string): void {
    this.currentPassword.set(value);
    this.reset();

    if (!value) return;

    const lengthError = this.getLengthError(value);
    if (lengthError) {
      this.validationError.set(lengthError);
      return;
    }

    this.isChecking.set(true);
    this.passwordInput$.next({ password: value });
  }

  reset(): void {
    this.strength.set(null);
    this.hint.set('');
    this.suggestions.set([]);
    this.validationError.set(null);
    this.isChecking.set(false);
    this.isAcceptable.set(false);
  }

  private applyResult(password: string, result: any): void {
    console.log(result);

    const score = result.score ?? 0;

    this.strength.set(this.mapStrength(score));
    this.hint.set(result.feedback?.warning || '');
    this.suggestions.set(result.feedback?.suggestions || []);
    this.isChecking.set(false);
    this.validationError.set(null);
    this.isAcceptable.set(false);

    if (this.isPwned(password, result)) {
      this.validationError.set(
        'This password appears in known data breaches. Please choose a different one.',
      );
      return;
    }

    const guesses = Number(result.guesses);
    const tooEasy = Number.isFinite(guesses) && guesses < this.commonPasswordMaxGuesses;

    if (tooEasy || score <= 1) {
      this.validationError.set('This password is too common or easy to guess.');
      return;
    }

    this.isAcceptable.set(true);
  }

  private getLengthError(password: string): string | null {
    if (password.length < this.minPasswordLength) {
      return `Password must be at least ${this.minPasswordLength} characters long.`;
    }
    if (password.length > this.maxPasswordLength) {
      return `Password must be at most ${this.maxPasswordLength} characters long.`;
    }
    return null;
  }

  private mapStrength(score: number): PasswordStrength {
    if (score <= 1) return 'weak';
    if (score < 4)  return 'medium';
    return 'strong';
  }

  private isPwned(password: string, result: any): boolean {
    return result.sequence?.some(
      (match: any) =>
        match.pattern === 'pwned' &&
        match.i === 0 &&
        match.j === password.length - 1,
    );
  }
}