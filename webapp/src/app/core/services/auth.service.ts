import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import {catchError, finalize, map, switchMap, tap} from 'rxjs/operators';
import { Observable, throwError } from 'rxjs';
import { RegisterRequestDto } from '../../features/unregistered/registration/registration';
import { ConfigService } from './config.service';
import { CaRegisterRequestDto } from '../../features/admin/ca-registration/ca-registration';
export interface LoginRequestDto {
  email: string;
  password: string;
}

export interface LoginResponseDto {
  accessToken: string;
  refreshToken: string;
  userRole: string;
  requiresTwoFactor: boolean;
  pendingToken: string;
}

export interface TwoFactorSetupResponse {
  secret: string;
  qrCodeUrl: string;
}

export interface UserProfileDTO {
  id: number;
  email: string;
  firstName: string;
  lastName: string;
  role: string;
  organization: string;
  twoFactorEnabled: boolean;
}

@Injectable({
  providedIn: 'root',
})

export class AuthService {
  constructor(
    private http: HttpClient,
    private config: ConfigService
  ) {
    this.accessToken = localStorage.getItem(this.tokenKey);
    this.refreshToken = localStorage.getItem(this.refreshTokenKey);
    this.userRole = localStorage.getItem(this.roleKey);
  }
  private accessToken: string | null = null;
  private userRole: string | null = null;
  private refreshToken: string | null = null;

  private readonly tokenKey: string = "pki.access_token"
  private readonly refreshTokenKey: string = "pki.refresh_token"
  private readonly roleKey = 'pki.user_role';


  public tokenIsPresent() : boolean {
    return !!this.getToken();
  }

  public getToken() : string | null {
    return this.accessToken ?? localStorage.getItem(this.tokenKey);
  }
  public getRefreshToken(): string | null {
    return this.refreshToken ?? localStorage.getItem(this.refreshTokenKey);
  }

  public register(req: RegisterRequestDto) : Observable<Object> {
    return this.http.post(this.config.registerUrl, req);
  }

  public registerCA(req: CaRegisterRequestDto) : Observable<Object> {
    return this.http.post(this.config.registerCAUrl, req);
  }

  public activateAccount(activationToken: string, challengeSolution: string) : Observable<Object> {
    return this.http.post(this.config.activateUrl, {activationToken, challengeSolution});
  }

  public getChallenge(token: string): Observable<{ challenge: string }> {
    return this.http.get<{ challenge: string }>(`${this.config.challengeUrl}?token=${token}`);
  }

  public getPasswordChallenge(email: string): Observable<{ challenge: string }> {
    return this.http.get<{ challenge: string }>(`${this.config.passwordChallengeUrl}?email=${email}`);
  }

  public login(req: LoginRequestDto): Observable<LoginResponseDto> {
    return this.http.post<LoginResponseDto>(this.config.loginUrl, req).pipe(
      tap(response => {
        this.accessToken = response.accessToken;
        this.refreshToken = response.refreshToken;
        this.userRole = response.userRole;

        localStorage.setItem(this.tokenKey, response.accessToken);
        localStorage.setItem(this.refreshTokenKey, response.refreshToken);
        localStorage.setItem(this.roleKey, response.userRole);
      })
    );
  }
  public refreshAccessToken(): Observable<{ accessToken: string; refreshToken: string }> {
    return this.http.post<{ accessToken: string; refreshToken: string }>(
      `${this.config.baseUrl}/auth/refresh`,
      { refreshToken: this.getRefreshToken() }
    ).pipe(
      tap(response => {
        this.accessToken = response.accessToken;
        this.refreshToken = response.refreshToken;

        localStorage.setItem(this.tokenKey, response.accessToken);
        localStorage.setItem(this.refreshTokenKey, response.refreshToken);
      })
    );
  }

  public getRole(): string | null {
    return this.userRole ?? localStorage.getItem(this.roleKey);
  }

  public activateCAAccount(activationToken: string, challengeSolution: string, password: string, confirmPassword: string) : Observable<Object> {
    return this.http.post(this.config.activateCAUrl, {activationToken, challengeSolution, password, confirmPassword});
  }

  public changePassword(email: string, solution: string, password: string, confirmPassword: string) {
    return this.http.post(this.config.changePasswordUrl, {email, solution, password, confirmPassword});
  }

  getCurrentUser() {
    return this.http.get<UserProfileDTO>(`${this.config.baseUrl}/auth/me`);
  }
  public logout(): Observable<Object> {
    return this.http.post(`${this.config.baseUrl}/auth/logout`, {}).pipe(
      finalize(() => {
        this.accessToken = null;
        this.refreshToken = null;
        this.userRole = null;

        localStorage.removeItem(this.tokenKey);
        localStorage.removeItem(this.refreshTokenKey);
        localStorage.removeItem(this.roleKey);
      })
    );
  }

  public setup2fa(): Observable<TwoFactorSetupResponse> {
    return this.http.post<TwoFactorSetupResponse>(`${this.config.baseUrl}/auth/2fa/setup`, {});
  }

  public enable2fa(totpCode: string): Observable<void> {
    return this.http.post<void>(`${this.config.baseUrl}/auth/2fa/enable`, { totpCode });
  }

  public disable2fa(totpCode: string): Observable<void> {
    return this.http.post<void>(`${this.config.baseUrl}/auth/2fa/disable`, { totpCode });
  }

  public verify2fa(pendingToken: string, totpCode: string): Observable<LoginResponseDto> {
    return this.http.post<LoginResponseDto>(`${this.config.baseUrl}/auth/2fa/verify`, { pendingToken, totpCode }).pipe(
      tap(response => {
        this.accessToken = response.accessToken;
        this.refreshToken = response.refreshToken;
        this.userRole = response.userRole;
        localStorage.setItem(this.tokenKey, response.accessToken);
        localStorage.setItem(this.refreshTokenKey, response.refreshToken);
        localStorage.setItem(this.roleKey, response.userRole);
      })
    );
  }
}
