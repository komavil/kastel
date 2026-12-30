import { Component, Input, OnChanges } from '@angular/core';
import { ApiService } from '../services/api.service';
import { I18nService } from '../services/i18n.service';
import { SdkService } from '../services/sdk.service';

/** Onglet « Compte et SQL » d'une VM (Surveiller > kastel) : identifiant invité de la VM (lié ou non, partagé par
 *  plusieurs VM, compte partagé du SLA ; lier, délier, tester), journaux SQL Server (bases, décision et raison,
 *  dernier journal, RPO SQL, heures restaurables ; sauvegarde immédiate). La restauration à une heure précise se fait
 *  dans l'interface de kastel (aperçu, remplacement avec ré-authentification). Textes venus de l'invité (bases,
 *  raisons, outil relevé) affichés en texte seulement (interpolation Angular). */
@Component({
  selector: 'kt-invite-sql',
  template: `
<kt-erreur [message]="erreur"></kt-erreur>
<h3 class="kt-titre">{{ 'Identifiant invité' | t }}</h3>
<div class="kt-aide">{{ 'Un identifiant par VM : un invité compromis ne peut pas rejouer son compte sur les autres VM.' | t }}</div>
<ng-container *ngIf="g">
  <div class="kt-gc" *ngFor="let k of systemes">
    <div class="kt-nv">
      <span class="k">{{ 'Système' | t }}</span><span>{{ k === 'windows' ? 'Windows' : 'Linux' }}</span>
      <ng-container *ngIf="g[k] as c; else sans">
        <span class="k">{{ 'Identifiant lié' | t }}</span><span><b>{{ c.name }}</b> — <span class="kt-mono">{{ c.username }}</span></span>
        <span class="k">{{ 'Partage' | t }}</span>
        <span [class.kt-alerte]="c.vm_count > 1" [class.kt-ok]="c.vm_count <= 1">{{ c.vm_count > 1 ? ('partagé par {0} VM' | t: c.vm_count) : ('propre à la VM' | t) }}</span>
        <span class="k">{{ 'Usages' | t }}</span><span>{{ usages(c.usages) }}</span>
        <span class="k">{{ 'Dernier test' | t }}</span>
        <span>
          <kt-etat *ngIf="c.last_test" [valeur]="c.last_test_ok ? 'réussie' : 'échec'"></kt-etat>
          <span *ngIf="c.last_test"> {{ c.last_test | date_vc }}</span>
          <span *ngIf="!c.last_test">{{ 'jamais testé' | t }}</span>
        </span>
      </ng-container>
      <ng-template #sans>
        <span class="k">{{ 'Identifiant lié' | t }}</span>
        <span [class.kt-alerte]="g.sla_shared?.[k]">{{ g.sla_shared?.[k] ? ('compte partagé du SLA' | t) : ('aucun identifiant' | t) }}</span>
      </ng-template>
    </div>
    <div class="alert alert-warning" role="alert" *ngIf="!g[k] && g.sla_shared?.[k]">
      <div class="alert-items"><div class="alert-item static">
        <div class="alert-icon-wrapper"><cds-icon class="alert-icon" shape="exclamation-triangle"></cds-icon></div>
        <span class="alert-text"><b>{{ 'Cette VM utilise le compte partagé de son SLA.' | t }}</b> {{ 'Un invité compromis peut le lire et le rejouer sur les autres VM du SLA : lier un identifiant propre à la VM.' | t }}</span>
      </div></div>
    </div>
    <div class="kt-actions">
      <button class="btn btn-sm btn-outline" *ngIf="g[k]" [disabled]="occupe" (click)="tester(k)">{{ 'Tester' | t }}</button>
      <ng-container *ngIf="g.choices">
        <select class="kt-select" [(ngModel)]="choix[k]" [attr.aria-label]="'Identifiant' | t">
          <option [ngValue]="null">{{ '— choisir —' | t }}</option>
          <option *ngFor="let c of choixDe(k)" [ngValue]="c.id">{{ c.name }} · {{ c.username }}{{ c.vm_count ? ' · ' + c.vm_count + ' VM' : '' }}</option>
        </select>
        <button class="btn btn-sm btn-outline" [disabled]="occupe || !choix[k]" (click)="lier(k, choix[k])">{{ 'Lier' | t }}</button>
        <button class="btn btn-sm btn-danger-outline" *ngIf="g[k]" [disabled]="occupe" (click)="lier(k, null)">{{ 'Délier' | t }}</button>
      </ng-container>
    </div>
    <div class="kt-aide" *ngIf="resultat[k]" [class.kt-ok]="resultat[k].ok" [class.kt-danger]="!resultat[k].ok">{{ resultat[k].vm }} : {{ resultat[k].detail | serveur }}</div>
  </div>
  <div class="kt-aide" *ngIf="g.choices">{{ 'Les identifiants se créent dans kastel (Infrastructure › Hyperviseurs › Comptes invités) : un compte local dédié par VM, jamais un compte de domaine privilégié.' | t }}</div>
</ng-container>

<h3 class="kt-titre">{{ 'Journaux SQL Server' | t }}</h3>
<ng-container *ngIf="sql">
  <div class="kt-aide" *ngIf="!sql.enabled && !sql.databases.length">{{ 'Journaux SQL non sauvegardés par kastel : à activer dans le SLA de la VM (ou niveau Gold / Platinum).' | t }}</div>
  <ng-container *ngIf="sql.enabled || sql.databases.length">
    <div class="kt-nv">
      <span class="k">{{ 'Fréquence' | t }}</span><span>{{ sql.enabled ? ('journaux toutes les {0} min' | t: sql.minutes) : ('désactivé dans le SLA' | t) }}</span>
      <span class="k">{{ 'Conservation' | t }}</span><span>{{ '{0} jours' | t: sql.retention_days }}</span>
      <span class="k">{{ 'Dernier passage' | t }}</span>
      <span><kt-etat *ngIf="sql.last_run" [valeur]="sql.last_ok ? 'réussie' : 'échec'"></kt-etat> {{ sql.last_run | date_vc }}</span>
      <span class="k" *ngIf="sql.last_error">{{ 'Dernière erreur' | t }}</span><span *ngIf="sql.last_error" class="kt-danger">{{ sql.last_error | serveur }}</span>
    </div>
    <div class="alert alert-warning" role="alert" *ngFor="let b of etrangeres()">
      <div class="alert-items"><div class="alert-item static">
        <div class="alert-icon-wrapper"><cds-icon class="alert-icon" shape="exclamation-triangle"></cds-icon></div>
        <span class="alert-text"><b>{{ b.database }} — {{ 'Journaux sauvegardés par un autre outil : kastel ne les sauvegarde pas pour cette base (sinon la chaîne de l\\'autre outil serait cassée)' | t }}</b> ({{ b.foreign_tool }})</span>
      </div></div>
    </div>
    <clr-datagrid>
      <clr-dg-column>{{ 'Base' | t }}</clr-dg-column>
      <clr-dg-column>{{ 'Décision' | t }}</clr-dg-column>
      <clr-dg-column>{{ 'Dernier journal' | t }}</clr-dg-column>
      <clr-dg-column>{{ 'RPO SQL' | t }}</clr-dg-column>
      <clr-dg-column>{{ 'Heures restaurables' | t }}</clr-dg-column>
      <clr-dg-placeholder>{{ 'Aucune base relevée : l\\'inventaire SQL se fait au premier passage.' | t }}</clr-dg-placeholder>
      <clr-dg-row *clrDgItems="let b of sql.databases" [clrDgItem]="b">
        <clr-dg-cell><b>{{ b.database }}</b><span class="kt-aide" *ngIf="b.instance !== 'MSSQLSERVER'"> {{ b.instance }}</span></clr-dg-cell>
        <clr-dg-cell>{{ decision(b.decision) | t }}<div class="kt-aide" *ngIf="b.reason && b.reason !== b.decision">{{ b.reason | serveur }}</div></clr-dg-cell>
        <clr-dg-cell>{{ b.last_log | date_vc }}</clr-dg-cell>
        <clr-dg-cell>{{ b.rpo_s | duree }}</clr-dg-cell>
        <clr-dg-cell><div *ngFor="let w of (b.windows || []).slice(-2).reverse()">{{ w.from | date_vc }} → {{ w.to | date_vc }}</div><span *ngIf="!b.windows?.length">—</span></clr-dg-cell>
      </clr-dg-row>
      <clr-dg-footer>{{ sql.databases.length }} {{ 'élément(s)' | t }}</clr-dg-footer>
    </clr-datagrid>
    <div class="kt-actions">
      <button class="btn btn-sm btn-primary" *ngIf="sql.enabled" [disabled]="occupe" (click)="sauvegarder()">{{ 'Sauvegarder les journaux maintenant' | t }}</button>
    </div>
    <div class="kt-aide">{{ 'Restaurer une base à une heure précise : interface de kastel, panneau de la VM (aperçu avant validation).' | t }}</div>
    <kt-session *ngIf="session" [id]="session" [ouvert]="true"></kt-session>
  </ng-container>
</ng-container>`,
})
export class InviteSqlComponent implements OnChanges {
  @Input() urn: string | null = null;
  @Input() version = 0;
  g: any = null;
  sql: any = null;
  erreur = '';
  occupe = false;
  session: string | null = null;
  choix: { [k: string]: string | null } = { windows: null, linux: null };
  resultat: { [k: string]: any } = {};
  private static readonly USAGES: { [k: string]: string } = { scripts: 'Scripts pré et post', vss: 'Writers VSS', sql: 'Journaux SQL Server', reip: 'Changement d\'adresse' };
  private static readonly DECISIONS: { [k: string]: string } = { journal: 'journal', base: 'base complète', aucune: 'non sauvegardée' };

  constructor(private api: ApiService, public sdk: SdkService, private i18n: I18nService) {}

  get systemes(): string[] { return this.g?.system ? [this.g.system] : ['windows', 'linux']; }

  ngOnChanges() { this.charger(); }

  async charger() {
    if (!this.urn) { return; }
    try {
      const [g, s] = await Promise.all([this.api.get('/guest-credential', { urn: this.urn }).catch((e: any) => { this.erreur = e.message; return null; }),
        this.api.get('/sql', { urn: this.urn })]);
      this.g = g;
      this.sql = s;
      if (g) { for (const k of ['windows', 'linux']) { this.choix[k] = g[k]?.id || null; } }
    } catch (e: any) { this.erreur = e.message; }
  }

  usages(u: string[]): string { return (u || []).map(x => this.i18n.t(InviteSqlComponent.USAGES[x] || x)).join(', '); }
  decision(d: string): string { return InviteSqlComponent.DECISIONS[d] || d || '—'; }
  choixDe(k: string): any[] { return (this.g?.choices || []).filter((c: any) => c.os_kind === k); }
  etrangeres(): any[] { return (this.sql?.databases || []).filter((b: any) => b.foreign_tool); }

  async tester(k: string) {
    this.occupe = true;
    try { this.resultat[k] = await this.api.post('/guest-credential/test', { urn: this.urn, os_kind: k }); this.erreur = ''; await this.charger(); } catch (e: any) { this.erreur = e.message; }
    this.occupe = false;
  }

  async lier(k: string, id: string | null) {
    this.occupe = true;
    try { this.g = { ...(await this.api.post('/guest-credential', { urn: this.urn, os_kind: k, credential_id: id })), choices: this.g?.choices }; this.erreur = ''; await this.charger(); } catch (e: any) { this.erreur = e.message; }
    this.occupe = false;
  }

  async sauvegarder() {
    this.occupe = true;
    try { this.session = (await this.api.post('/sql/run', { urn: this.urn })).session; this.erreur = ''; } catch (e: any) { this.erreur = e.message; }
    this.occupe = false;
  }
}
