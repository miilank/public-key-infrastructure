import { Component } from '@angular/core';
import { HeaderComponent } from "../../shared/header.component";
import { RouterModule } from "@angular/router";
import { CaSidebar } from "../ca-sidebar/ca-sidebar";

@Component({
  selector: 'app-ca-layout',
  imports: [HeaderComponent, RouterModule, CaSidebar],
  templateUrl: './ca-layout.html',
})
export class CaLayout {

}
