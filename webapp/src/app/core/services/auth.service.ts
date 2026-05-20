import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { catchError, map, switchMap, tap } from 'rxjs/operators';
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
  role: string;
}

export interface UserProfileDTO {
  id: number;
  email: string;
  firstName: string;
  lastName: string;
  role: string;
  organization: string;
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
    this.userRole = localStorage.getItem(this.roleKey);
  }
  private accessToken: string | null = null;
  private userRole: string | null = null;
  private tokenKey: string = "pki.access_token"
  private readonly roleKey = 'pki.user_role';


  public tokenIsPresent() : boolean {
    return !!this.getToken();
  }

  public getToken() : string | null {
    return this.accessToken ?? localStorage.getItem(this.tokenKey);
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
        this.userRole = response.role;
        localStorage.setItem(this.tokenKey, this.accessToken);
        localStorage.setItem(this.roleKey, this.userRole);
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
  public logout(): void {
    this.accessToken = null;
    this.userRole = null;
    localStorage.removeItem(this.tokenKey);
    localStorage.removeItem(this.roleKey);
  }
}
