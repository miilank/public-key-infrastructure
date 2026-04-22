import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { catchError, map, switchMap, tap } from 'rxjs/operators';
import { Observable, throwError } from 'rxjs';
import { RegisterRequestDto } from '../../features/unregistered/registration/registration';
import { ConfigService } from './config.service';
import { CaRegisterRequestDto } from '../../features/admin/ca-registration/ca-registration';

@Injectable({
  providedIn: 'root',
})
export class AuthService {
  constructor(
    private http: HttpClient,
    private config: ConfigService
  ) {
  }

  public tokenIsPresent() : boolean {    
    return !!this.getToken();
  }

  public getToken() : string | null {
    return null;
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

  public activateCAAccount(activationToken: string, challengeSolution: string, password: string, confirmPassword: string) : Observable<Object> {
    return this.http.post(this.config.activateCAUrl, {activationToken, challengeSolution, password, confirmPassword});
  }

}
