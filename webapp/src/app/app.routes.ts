import { Routes } from '@angular/router';
import { RegistrationComponent } from './features/unregistered/registration/registration';
import { UserActivationComponent } from './features/unregistered/user-activation/user-activation';
import {LoginComponent} from './features/unregistered/login/login';
import {CertificateListComponent} from './features/registered/certificates/certificate-list/certificate-list.component';


export const routes: Routes = [
    { path: 'register', component: RegistrationComponent },
    { path: 'activate', component: UserActivationComponent},
    { path: 'signin', component: LoginComponent },
    { path: 'my-certificates', component: CertificateListComponent }
];
