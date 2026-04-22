import { Injectable } from "@angular/core";

@Injectable({
  providedIn: 'root'
})
export class ConfigService {
  public baseUrl = 'http://localhost:8080/api';

  public loginUrl = this.baseUrl + '/auth/login';
  public registerUrl = this.baseUrl + '/auth/register';
  public challengeUrl = this.baseUrl + '/auth/challenge';
  public activateUrl = this.baseUrl + "/auth/activate";

  public registerCAUrl = this.baseUrl + '/auth/register-ca';
  public activateCAUrl = this.baseUrl + "/auth/activate-ca";

  public createOrgUrl = this.baseUrl + '/organizations'
}