import { Component } from '@angular/core';
import { HeaderComponent } from "../../../shared/header.component";
import { RouterModule } from "@angular/router";
import { AdminSidebar } from "../../admin-sidebar/admin-sidebar";

@Component({
  selector: 'app-admin-layout',
  imports: [HeaderComponent, RouterModule, AdminSidebar],
  templateUrl: './admin-layout.html',
})
export class AdminLayout {

}
