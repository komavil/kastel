import { Component, Input, OnChanges } from '@angular/core';
import { ApiService } from '../services/api.service';
import { I18nService } from '../services/i18n.service';
import { SdkService } from '../services/sdk.service';

/** Onglet « Sauvegardes » d'une VM (Surveiller › kastel) : ligne de synthèse (niveau, RPO visé et prouvé, dernier
 *  test, copie hors site, note de conformité), frise des 30 derniers jours, détail d'un jour au clic, contrôles de la
 *  note repliés. */
@Component({
  selector: 'kt-sauvegardes',
  template: `
<kt-erreur [message]="erreur"></kt-erreur>
<span class="spinner spinner-inline" *ngIf="!h && !erreur"></span>
<ng-container *ngIf="h?.known === false">
  <p class="kt-aide-txt">{{ 'VM hors du périmètre de kastel.' | t }}</p>
</ng-container>
<ng-container *ngIf="h?.known">
  <div class="kt-synth">
    <div class="kt-si">
      <span class="k">{{ 'Niveau' | t }}</span>
      <span class="v"><kt-niveau [niveau]="h.level" [sla]="h.sla?.name"></kt-niveau><span class="badge" *ngIf="h.pca?.requested">{{ 'PCA' | t }}</span></span>
      <span class="s" *ngIf="h.sla_source">{{ source(h.sla_source) }}</span>
    </div>
    <div class="kt-si">
      <span class="k">{{ 'RPO visé' | t }}</span>
      <span class="v">{{ h.rpo_hours ? (h.rpo_hours * 3600 | duree) : '—' }}</span>
      <span class="s" *ngIf="h.rto_hours">{{ 'RTO visé {0}' | t: (h.rto_hours * 3600 | duree) }}</span>
    </div>
    <div class="kt-si">
      <span class="k">{{ 'RPO prouvé' | t }}</span>
      <span class="v" [ngClass]="classe(ctl('rpo_prouve'))"><cds-icon [attr.shape]="icone(ctl('rpo_prouve'))" [attr.solid]="true" size="16"></cds-icon>{{ h.proven_point ? (now - h.proven_point | duree) : ('aucun' | t) }}</span>
      <span class="s">{{ h.proven_point ? ('point vérifié du {0}' | t: (h.proven_point | date_vc)) : ('aucun point vérifié' | t) }}</span>
    </div>
    <div class="kt-si">
      <span class="k">{{ 'Dernier test' | t }}</span>
      <span class="v" [ngClass]="h.last_test ? (h.last_test.ok ? 'kt-ok' : 'kt-danger') : 'kt-alerte'"><cds-icon [attr.shape]="h.last_test ? (h.last_test.ok ? 'check-circle' : 'exclamation-circle') : 'exclamation-triangle'" [attr.solid]="true" size="16"></cds-icon>{{ h.last_test ? ((h.last_test.ok ? 'réussi' : 'en échec') | t) : ('jamais' | t) }}</span>
      <span class="s" *ngIf="h.last_test">{{ i18n.depuis(h.last_test.at) }}</span>
    </div>
    <div class="kt-si">
      <span class="k">{{ 'Copie hors site' | t }}</span>
      <span class="v" [ngClass]="classe(ctl('hors_site'))"><cds-icon [attr.shape]="icone(ctl('hors_site'))" [attr.solid]="true" size="16"></cds-icon>{{ horsSite() }}</span>
      <span class="s" *ngIf="h.offsite?.repository">{{ h.offsite.repository.name }}</span>
    </div>
    <div class="kt-si kt-si-note">
      <span class="k">{{ 'Conformité' | t }}</span>
      <span class="v" [ngClass]="note(h.conformity?.score)">{{ h.conformity?.score ?? '—' }} %</span>
      <span class="kt-jauge" role="meter" aria-valuemin="0" aria-valuemax="100" [attr.aria-valuenow]="h.conformity?.score || 0" [attr.aria-label]="'Conformité' | t"><i [ngClass]="note(h.conformity?.score)" [style.width.%]="h.conformity?.score || 0"></i></span>
    </div>
  </div>

  <div class="alert alert-warning alert-sm" role="alert" *ngIf="h.exception?.level">
    <div class="alert-items"><div class="alert-item static">
      <div class="alert-icon-wrapper"><cds-icon class="alert-icon" shape="exclamation-triangle"></cds-icon></div>
      <span class="alert-text">{{ 'Exception en cours jusqu\\'au {0} : la VM suit le niveau {1}.' | t: (h.exception.until | date_vc) : nom(h.exception.level) }}{{ h.exception.reason ? ' — ' + h.exception.reason : '' }}</span>
    </div></div>
  </div>

  <div class="kt-sous-titre">{{ 'Sauvegardes des {0} derniers jours' | t: h.frise.days.length }}</div>
  <kt-frise [jours]="h.frise.days" [points]="h.points" [sel]="sel" (jourChange)="sel = $event"></kt-frise>

  <details class="kt-details">
    <summary>{{ 'Contrôles de la note de conformité' | t }}</summary>
    <ul class="kt-ctl">
      <li *ngFor="let c of h.conformity?.checks">
        <span class="kt-etat" [ngClass]="classe(c)"><cds-icon [attr.shape]="icone(c)" [attr.solid]="c.state !== 'na'" size="16"></cds-icon>{{ i18n.serveur(c.label) }}</span>
        <span class="kt-aide-txt">{{ i18n.serveur(c.detail) }}</span>
      </li>
    </ul>
  </details>
</ng-container>`,
})
export class SauvegardesComponent implements OnChanges {
  @Input() urn: string | null = null;
  @Input() version = 0;            // incrémentée par la vue pour relire (Actualiser, rafraîchissement global)
  h: any = null;
  erreur = '';
  sel: number | null = null;
  now = Date.now() / 1000;

  constructor(private api: ApiService, private sdk: SdkService, public i18n: I18nService) {}

  ngOnChanges() { this.charger(); }

  async charger() {
    if (!this.urn) { return; }
    try {
      this.h = await this.api.get('/history', { urn: this.urn, days: 30, tz: new Date().getTimezoneOffset() });
      this.now = this.h.now || Date.now() / 1000;
      this.erreur = '';
    } catch (e: any) { this.erreur = e.message; }
  }

  ctl(cle: string): any { return (this.h?.conformity?.checks || []).find((c: any) => c.key === cle) || null; }
  classe(c: any): string { return !c ? 'kt-neutre' : c.state === 'ok' ? 'kt-ok' : c.state === 'warn' ? 'kt-alerte' : c.state === 'ko' ? 'kt-danger' : 'kt-neutre'; }
  icone(c: any): string { return !c ? 'circle' : c.state === 'ok' ? 'check-circle' : c.state === 'warn' ? 'exclamation-triangle' : c.state === 'ko' ? 'exclamation-circle' : 'circle'; }
  note(s: number | null | undefined): string { return s === null || s === undefined ? 'kt-neutre' : s >= 80 ? 'kt-ok' : s >= 50 ? 'kt-alerte' : 'kt-danger'; }
  nom(n: string): string { const m: any = { platinum: 'Platinum', gold: 'Gold', silver: 'Silver', bronze: 'Bronze' }; return m[n] || n; }

  source(s: string): string {
    if (s === 'VM') { return this.i18n.t('affecté à la VM'); }
    const m = /^(étiquette|dossier|exception) (.*)$/.exec(s);
    return m ? this.i18n.t(m[1]) + ' ' + m[2] : s;
  }

  horsSite(): string {
    const o = this.h?.offsite;
    if (!o || !o.every_days) { return this.i18n.t('non prévue'); }
    if (!o.repository) { return this.i18n.t('aucun dépôt hors site'); }
    return o.last_copy ? this.i18n.depuis(o.last_copy) : this.i18n.t('aucune copie');
  }
}

/** Onglet « Vue globale » d'un centre de données ou d'un cluster : choix du dossier, totaux (VM par niveau,
 *  conformité moyenne, en défaut, RPO non tenu, sans test réussi, PCA), frise agrégée. Jamais de liste VM par VM. */
@Component({
  selector: 'kt-vue-globale',
  template: `
<div class="alert alert-warning" role="alert" *ngIf="occupeServeur">
  <div class="alert-items"><div class="alert-item static">
    <div class="alert-icon-wrapper"><cds-icon class="alert-icon" shape="exclamation-triangle"></cds-icon></div>
    <span class="alert-text">{{ 'Calculs en cours sur l\\'appliance : réessayez dans un instant.' | t }}</span>
    <div class="alert-actions"><button class="btn btn-sm alert-action" (click)="charger()">{{ 'Réessayer' | t }}</button></div>
  </div></div>
</div>
<kt-erreur [message]="erreur"></kt-erreur>
<span class="spinner spinner-inline" *ngIf="!d && !erreur && !occupeServeur"></span>
<ng-container *ngIf="d">
  <div class="kt-filtre">
    <label for="kt-dossier">{{ 'Dossier' | t }}</label>
    <div class="clr-select-wrapper">
      <select id="kt-dossier" class="clr-select" [ngModel]="dossier" (ngModelChange)="dossier = $event; charger()">
        <option value="">{{ 'Tout : {0}' | t: d.name }}</option>
        <option *ngFor="let f of d.folders" [value]="f.path">{{ indent(f.path) }}{{ feuille(f.path) }} ({{ f.vms }})</option>
      </select>
    </div>
    <span class="spinner spinner-inline" *ngIf="charge"></span>
  </div>
  <ng-container *ngIf="d.total as t">
    <div class="kt-kpi kt-kpi-g">
      <div class="card"><div class="card-block"><div class="v">{{ t.vms }}</div><div class="l">{{ 'VM' | t }}</div></div></div>
      <div class="card"><div class="card-block"><div class="v" [ngClass]="note(t.score)">{{ t.score ?? '—' }}{{ t.score !== null && t.score !== undefined ? ' %' : '' }}</div><div class="l">{{ 'Conformité moyenne' | t }}</div></div></div>
      <div class="card"><div class="card-block"><div class="v" [class.kt-danger]="t.failing">{{ t.failing }}</div><div class="l">{{ 'En défaut (note sous 50 %)' | t }}</div></div></div>
      <div class="card"><div class="card-block"><div class="v" [class.kt-danger]="t.rpo_ko">{{ t.rpo_ko }}</div><div class="l">{{ 'RPO non tenu' | t }}</div></div></div>
      <div class="card"><div class="card-block"><div class="v" [class.kt-alerte]="t.untested">{{ t.untested }}</div><div class="l">{{ 'Sans test réussi' | t }}</div></div></div>
      <div class="card"><div class="card-block"><div class="v">{{ t.pca }}</div><div class="l">{{ 'PCA demandé' | t }}</div></div></div>
      <div class="card" *ngIf="t.exceptions"><div class="card-block"><div class="v kt-alerte">{{ t.exceptions }}</div><div class="l">{{ 'Exceptions en cours' | t }}</div></div></div>
    </div>
    <div class="kt-sous-titre">{{ 'VM par niveau de service' | t }}</div>
    <div class="kt-rep" role="img" [attr.aria-label]="repartitionTexte(t)">
      <span *ngFor="let n of niveaux" class="kt-rep-seg" [ngClass]="'kt-niv-' + n" [style.flex-grow]="t.levels[n] || 0" [hidden]="!t.levels[n]"></span>
    </div>
    <ul class="kt-leg kt-leg-niv">
      <li *ngFor="let n of niveaux"><span class="kt-niv" [ngClass]="'kt-niv-' + n"><i aria-hidden="true"></i>{{ libNiveau(n) }}</span><b>{{ t.levels[n] || 0 }}</b></li>
    </ul>
  </ng-container>
  <div class="kt-sous-titre">{{ 'État des VM sur les {0} derniers jours' | t: d.frise.days.length }}</div>
  <p class="kt-aide-txt" *ngIf="!d.frise.days.length">{{ 'Aucune VM connue de kastel ici.' | t }}</p>
  <kt-frise-groupe *ngIf="d.frise.days.length" [jours]="d.frise.days"></kt-frise-groupe>
  <p class="kt-aide-txt" *ngIf="d.truncated">{{ 'Frise calculée sur les 2 000 premières VM.' | t }}</p>
</ng-container>`,
})
export class VueGlobaleComponent implements OnChanges {
  @Input() urn: string | null = null;
  @Input() version = 0;
  d: any = null;
  dossier = '';
  charge = false;
  erreur = '';
  occupeServeur = false;
  readonly niveaux = ['platinum', 'gold', 'silver', 'bronze', 'custom', 'none'];

  constructor(private api: ApiService, private sdk: SdkService, public i18n: I18nService) {}

  ngOnChanges() { this.charger(); }

  async charger() {
    if (!this.urn) { return; }
    this.charge = true;
    try {
      this.d = await this.api.get('/overview', { urn: this.urn, folder: this.dossier || null, days: 30,
        tz: new Date().getTimezoneOffset() });
      this.erreur = '';
      this.occupeServeur = false;
    } catch (e: any) {
      if (e.statut === 429) { this.occupeServeur = true; this.erreur = ''; } else { this.erreur = e.message; }
    }
    this.charge = false;
  }

  note(s: number | null | undefined): string { return s === null || s === undefined ? 'kt-neutre' : s >= 80 ? 'kt-ok' : s >= 50 ? 'kt-alerte' : 'kt-danger'; }
  indent(p: string): string { return '\u00a0\u00a0\u00a0'.repeat(Math.max(0, p.split('/').length - 1)); }
  feuille(p: string): string { const x = p.split('/'); return x[x.length - 1]; }

  libNiveau(n: string): string {
    const m: any = { platinum: 'Platinum', gold: 'Gold', silver: 'Silver', bronze: 'Bronze' };
    return m[n] || (n === 'custom' ? this.i18n.t('SLA personnalisé') : this.i18n.t('Sans niveau'));
  }

  repartitionTexte(t: any): string {
    return this.niveaux.map(n => `${this.libNiveau(n)} ${t.levels[n] || 0}`).join(', ');
  }
}
