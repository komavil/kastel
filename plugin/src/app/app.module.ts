import { APP_INITIALIZER, NgModule } from '@angular/core';
import { BrowserModule } from '@angular/platform-browser';
import { BrowserAnimationsModule } from '@angular/platform-browser/animations';
import { HttpClientModule } from '@angular/common/http';
import { FormsModule } from '@angular/forms';
import { RouterModule, Routes } from '@angular/router';
import { ClarityModule } from '@clr/angular';
import '@cds/core/icon/register.js';
import { ClarityIcons, loadCoreIconSet, loadEssentialIconSet, refreshIcon, vmIcon, storageIcon, tagIcon, folderIcon,
  folderOpenIcon, fileIcon, linkIcon, homeIcon, downloadIcon, searchIcon, syncIcon, checkCircleIcon, circleIcon,
  exclamationTriangleIcon, exclamationCircleIcon, infoCircleIcon, buildingIcon, popOutIcon } from '@cds/core/icon';

import { RacineComponent } from './racine.component';
import { I18nService, ServeurLignesPipe, ServeurPipe, TPipe, OctetsPipe, DateVcPipe, DureePipe } from './services/i18n.service';
import { EtatComponent, ErreurComponent, SessionComponent } from './partage/partage.component';
import { ObjetComponent } from './vues/objet.component';
import { CarteComponent } from './vues/carte.component';
import { GlobalComponent } from './vues/global.component';
import { SlaComponent } from './actions/sla.component';
import { BackupComponent } from './actions/backup.component';
import { RestoreComponent } from './actions/restore.component';
import { FilesComponent } from './actions/files.component';
import { TestComponent } from './actions/test.component';
import { NiveauActionComponent } from './actions/niveau.component';
import { NiveauComponent, FriseComponent, FriseGroupeComponent } from './partage/reprise.component';
import { SauvegardesComponent, VueGlobaleComponent } from './vues/reprise.component';
import { SituationComponent } from './vues/situation.component';
import { InviteSqlComponent } from './vues/invite-sql.component';

loadCoreIconSet();
loadEssentialIconSet();
ClarityIcons.addIcons(refreshIcon, vmIcon, storageIcon, tagIcon, folderIcon, folderOpenIcon, fileIcon, linkIcon,
  homeIcon, downloadIcon, searchIcon, syncIcon, checkCircleIcon, circleIcon, exclamationTriangleIcon,
  exclamationCircleIcon, infoCircleIcon, buildingIcon, popOutIcon);

const routes: Routes = [
  { path: 'global', component: GlobalComponent },
  { path: 'objet', component: ObjetComponent },
  { path: 'carte', component: CarteComponent },
  { path: 'action/sla', component: SlaComponent },
  { path: 'action/backup', component: BackupComponent },
  { path: 'action/restore', component: RestoreComponent },
  { path: 'action/files', component: FilesComponent },
  { path: 'action/test', component: TestComponent },
  { path: 'action/niveau/:n', component: NiveauActionComponent },
  { path: '**', redirectTo: 'global' },
];

@NgModule({
  declarations: [RacineComponent, ServeurPipe, ServeurLignesPipe, TPipe, OctetsPipe, DateVcPipe, DureePipe, EtatComponent, ErreurComponent,
    SessionComponent, ObjetComponent, CarteComponent, GlobalComponent, SlaComponent, BackupComponent,
    RestoreComponent, FilesComponent, TestComponent, NiveauActionComponent, NiveauComponent, FriseComponent,
    FriseGroupeComponent, SauvegardesComponent, VueGlobaleComponent, SituationComponent, InviteSqlComponent],
  imports: [BrowserModule, BrowserAnimationsModule, HttpClientModule, FormsModule, ClarityModule,
    RouterModule.forRoot(routes, { useHash: true })],
  providers: [DateVcPipe,
    { provide: APP_INITIALIZER, useFactory: (i: I18nService) => () => i.charger(), deps: [I18nService], multi: true }],
  bootstrap: [RacineComponent],
})
export class AppModule {}
