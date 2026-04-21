import { Routes } from '@angular/router';
import { RegistrationComponent } from './features/unregistered/registration/registration';
import { UserActivationComponent } from './features/unregistered/user-activation/user-activation';


export const routes: Routes = [
    { path: 'register', component: RegistrationComponent },
    { path: 'activate', component: UserActivationComponent},
];
