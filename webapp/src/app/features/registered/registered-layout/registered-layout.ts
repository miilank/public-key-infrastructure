import { Component } from '@angular/core';
import { HeaderComponent } from "../../shared/header.component";
import { RouterModule } from "@angular/router";
import {RegisteredSidebar} from '../registered-sidebar/registered-sidebar';

@Component({
  selector: 'app-registered-layout',
  imports: [HeaderComponent, RouterModule, RegisteredSidebar],
  templateUrl: './registered-layout.html',
})
export class RegisteredLayout {

}
