import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { catchError, map, switchMap, tap } from 'rxjs/operators';
import { Observable, throwError } from 'rxjs';

@Injectable({
  providedIn: 'root',
})
export class AuthService {

  public tokenIsPresent() : boolean {    
    return !!this.getToken();
  }

  public getToken() : string | null {
    return null;
  }
  
}
