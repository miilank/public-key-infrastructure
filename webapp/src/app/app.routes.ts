import { Routes } from '@angular/router';
import { RegistrationComponent } from './features/unregistered/registration/registration';
import { UserActivationComponent } from './features/unregistered/user-activation/user-activation';
import { CaRegistrationComponent } from './features/admin/ca-registration/ca-registration';
import { CreateOrganizationComponent } from './features/admin/create-organization/create-organization';
import { CAActivationComponent } from './features/unregistered/ca-activation/ca-activation';


export const routes: Routes = [
    { path: 'register', component: RegistrationComponent },
    { path: 'activate', component: UserActivationComponent},
    { path: 'activate-ca', component: CAActivationComponent},
    { path: 'admin', children: [
        { path: 'register-ca', component: CaRegistrationComponent },
        { path: 'create-organization', component: CreateOrganizationComponent}
        ]
    }
];
