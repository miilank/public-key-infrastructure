import { Routes } from '@angular/router';
import { RegistrationComponent } from './features/unregistered/registration/registration';
import { UserActivationComponent } from './features/unregistered/user-activation/user-activation';
import { CaRegistrationComponent } from './features/admin/ca-registration/ca-registration';
import { CreateOrganizationComponent } from './features/admin/create-organization/create-organization';
import { CAActivationComponent } from './features/unregistered/ca-activation/ca-activation';
import {LoginComponent} from './features/unregistered/login/login';
import {CertificateListComponent} from './features/registered/certificates/certificate-list/certificate-list.component';
import { AdminCertificateCreationComponent } from './features/admin/certificate-creation/certificate-creation';
import { AllCertificatesComponent } from './features/admin/all-certificates/all-certificates.component';
import {CaCertificateListComponent} from './features/ca/ca-certificate-list/ca-certificate-list.component';
import {CaCertificateCreationComponent} from './features/ca/ca-certificate-creation/ca-certificate-creation';
import {AdminLayout} from './features/admin/admin-layout/admin-layout/admin-layout';
import {CaLayout} from './features/ca/ca-layout/ca-layout';
import { ResetPasswordComponent } from './features/shared/reset-password/reset-password';
import {TwoFaComponent} from './features/shared/two-fa/two-fa';
import {RegisteredLayout} from './features/registered/registered-layout/registered-layout';
import { AdminCertificateRevocationComponent } from './features/admin/certificate-revocation/certificate-revocation';
import { CACertificateRevocationComponent } from './features/ca/certificate-revocation/certificate-revocation';
import { CsrUploadComponent } from './features/registered/csr-upload/csr-upload';
import { AutogenerateComponent } from './features/registered/autogenerate/autogenerate';
import { UserCertificateRevocationComponent } from './features/registered/certificate-revocation/certificate-revocation';


export const routes: Routes = [
    { path: 'register', component: RegistrationComponent },
    {path: 'change-password', component: ResetPasswordComponent },
    { path: 'activate', component: UserActivationComponent},
    { path: 'activate-ca', component: CAActivationComponent},
    { path: 'sign-in', component: LoginComponent },
    { path: 'admin', component:AdminLayout, children: [
        { path: 'register-ca', component: CaRegistrationComponent },
        { path: 'create-organization', component: CreateOrganizationComponent},
        { path: 'create-certificate', component: AdminCertificateCreationComponent},
        { path: 'all-certificates', component: AllCertificatesComponent},
        { path: 'revoke-certificate', component: AdminCertificateRevocationComponent }
      ]
    },
    { path: 'ca', component: CaLayout, children: [
        { path: 'org-certificates', component: CaCertificateListComponent },
        { path: 'create-certificate', component: CaCertificateCreationComponent},
        { path: 'revoke-certificate', component: CACertificateRevocationComponent},
      ]
    },
    {
      path: 'user', component: RegisteredLayout, children: [
        { path: 'my-certificates', component: CertificateListComponent },
        { path: 'request-csr', component: CsrUploadComponent },
        { path: 'generate-certificate', component: AutogenerateComponent },
        { path: '2fa', component: TwoFaComponent },
        { path: 'revoke-certificate', component: UserCertificateRevocationComponent },
      ]
    },
    { path: '', redirectTo: 'sign-in', pathMatch: 'full' },
    { path: '**', redirectTo: 'sign-in' }
];
