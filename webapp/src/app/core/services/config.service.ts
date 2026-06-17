import { Injectable } from "@angular/core";

@Injectable({
  providedIn: 'root'
})
export class ConfigService {
  public baseUrl = 'https://localhost:8443/api';

  public loginUrl = this.baseUrl + '/auth/login';
  public registerUrl = this.baseUrl + '/auth/register';
  public challengeUrl = this.baseUrl + '/auth/challenge';
  public passwordChallengeUrl = this.baseUrl + '/auth/password-challenge';
  public changePasswordUrl = this.baseUrl + '/auth/change-password';
  public activateUrl = this.baseUrl + "/auth/activate";

  public registerCAUrl = this.baseUrl + '/auth/register-ca';
  public activateCAUrl = this.baseUrl + "/auth/activate-ca";

  public createOrgUrl = this.baseUrl + '/organizations'
}