import { Component, EventEmitter, Input, OnChanges, Output } from '@angular/core';
import { I18nService } from '../services/i18n.service';

/** Libellés des états d'un jour de la frise (server/kastel/frise.py : ok, warn, ko, idle, none). */
export const ETATS_JOUR = ['ok', 'warn', 'ko', 'idle', 'none'];
const L: any = {
  ok: 'Sauvegardé',
  warn: 'Sauvegardé, avec des échecs',
  ko: 'En défaut (RPO dépassé ou échec)',
  idle: 'Sans sauvegarde, RPO tenu',
  none: 'Non protégée',
};
/** Libellés courts (légende, frise agrégée). */
const T: any = {
  ok: 'sauvegardées',
  warn: 'avec des échecs',
  ko: 'en défaut',
  idle: 'sans sauvegarde, RPO tenu',
  none: 'non protégées',
};
export function libelleJour(i18n: I18nService, e: string): string { return i18n.t(L[e] || L.none); }
export function libelleCourt(i18n: I18nService, e: string): string { return i18n.t(T[e] || T.none); }

/** Signe dessiné dans la case d'un jour (16 × 16) : coche, point d'exclamation, croix, point ; rien avant la
 *  protection. La forme change avec l'état : la frise se lit sans les couleurs. */
export const GLYPHES: any = {
  ok: 'M3.6 8.4l2.9 2.9 5.9-6.6',
  warn: 'M8 3.4v6.1M8 12.4v.2',
  ko: 'M4.4 4.4l7.2 7.2M11.6 4.4l-7.2 7.2',
  idle: 'M8 8h.01',
  none: '',
};

/** Pastille de niveau de service : Platinum, Gold, Silver, Bronze, SLA personnalisé, aucun. */
@Component({
  selector: 'kt-niveau',
  template: `<span class="kt-niv" [ngClass]="'kt-niv-' + (niveau || (sla ? 'custom' : 'none'))"><i aria-hidden="true"></i>{{ libelle }}</span>`,
})
export class NiveauComponent {
  @Input() niveau: string | null = null;
  @Input() sla: string | null = null;
  constructor(private i18n: I18nService) {}
  get libelle(): string {
    const n: any = { platinum: 'Platinum', gold: 'Gold', silver: 'Silver', bronze: 'Bronze' };
    if (this.niveau && n[this.niveau]) { return n[this.niveau]; }
    return this.sla ? this.i18n.t('SLA {0}', this.sla) : this.i18n.t('Aucun niveau');
  }
}

/** Frise des sauvegardes d'une VM : une case par jour (couleur + signe), axe des dates, légende, détail du jour
 *  choisi (points du jour, échecs). */
@Component({
  selector: 'kt-frise',
  template: `
<div class="kt-frise" role="group" [attr.aria-label]="'Sauvegardes des {0} derniers jours' | t: jours.length">
  <button type="button" *ngFor="let j of jours; let i = index" class="kt-j" [ngClass]="'kt-e-' + j.state"
          [class.kt-sel]="i === sel" [attr.aria-pressed]="i === sel" [attr.aria-label]="aria(j)" [title]="aria(j)"
          (click)="choisir(i)">
    <svg viewBox="0 0 16 16" aria-hidden="true" focusable="false" *ngIf="glyphes[j.state]"><path [attr.d]="glyphes[j.state]"></path></svg>
  </button>
</div>
<div class="kt-axe" aria-hidden="true">
  <span>{{ jours.length ? i18n.jour(jours[0].start) : '' }}</span>
  <span>{{ jours.length > 2 ? i18n.jour(jours[mi].start) : '' }}</span>
  <span>{{ 'aujourd\\'hui' | t }}</span>
</div>
<ul class="kt-leg">
  <li *ngFor="let e of etats"><span class="kt-j kt-mini" [ngClass]="'kt-e-' + e"><svg viewBox="0 0 16 16" aria-hidden="true" *ngIf="glyphes[e]"><path [attr.d]="glyphes[e]"></path></svg></span>{{ lib(e) }}</li>
</ul>
<div class="kt-jour" *ngIf="jourChoisi as j" aria-live="polite">
  <div class="kt-jour-titre">
    <span class="kt-j kt-mini" [ngClass]="'kt-e-' + j.state"><svg viewBox="0 0 16 16" aria-hidden="true" *ngIf="glyphes[j.state]"><path [attr.d]="glyphes[j.state]"></path></svg></span>
    <b>{{ i18n.jour(j.start, true) }}</b><span>{{ lib(j.state) }}</span>
    <button type="button" class="btn btn-sm btn-link kt-jour-x" (click)="choisir(sel)">{{ 'Fermer' | t }}</button>
  </div>
  <p class="kt-danger kt-jour-echec" *ngIf="j.failed"><cds-icon shape="exclamation-circle" [attr.solid]="true" size="16"></cds-icon> {{ (j.failed > 1 ? '{0} sauvegardes en échec ce jour-là' : '{0} sauvegarde en échec ce jour-là') | t: j.failed }}</p>
  <ul class="kt-pts" *ngIf="pointsDuJour.length">
    <li *ngFor="let p of pointsDuJour">
      <span class="kt-h">{{ i18n.heure(p.created) }}</span>
      <span>{{ p.kind | t }}</span>
      <kt-etat [valeur]="p.verified"></kt-etat>
      <span class="badge badge-info" *ngIf="p.offsite">{{ 'copie hors site' | t }}</span>
    </li>
  </ul>
  <p class="kt-aide-txt" *ngIf="!pointsDuJour.length">{{ vide(j) }}</p>
</div>
<p class="kt-aide-txt" *ngIf="sel === null && jours.length">{{ 'Choisissez un jour pour voir ses points de restauration.' | t }}</p>`,
})
export class FriseComponent implements OnChanges {
  @Input() jours: any[] = [];
  @Input() points: any[] = [];
  @Output() jourChange = new EventEmitter<number | null>();
  @Input() sel: number | null = null;
  readonly glyphes = GLYPHES;
  readonly etats = ETATS_JOUR;

  constructor(public i18n: I18nService) {}

  ngOnChanges() { if (this.sel !== null && this.sel >= this.jours.length) { this.sel = null; } }

  get mi(): number { return Math.floor((this.jours.length - 1) / 2); }
  get jourChoisi(): any { return this.sel === null ? null : this.jours[this.sel]; }
  get pointsDuJour(): any[] {
    const j = this.jourChoisi;
    return j ? this.points.filter(p => p.created >= j.start && p.created < j.end + (j.end === j.start + 86400 ? 0 : 1)) : [];
  }

  lib(e: string): string { return libelleJour(this.i18n, e); }

  aria(j: any): string {
    let s = this.i18n.jour(j.start) + ' : ' + this.lib(j.state);
    if (j.points) { s += ' — ' + this.i18n.t(j.points > 1 ? '{0} points' : '{0} point', j.points); }
    if (j.failed) { s += ' — ' + this.i18n.t(j.failed > 1 ? '{0} échecs' : '{0} échec', j.failed); }
    return s;
  }

  vide(j: any): string {
    if (j.state === 'none') { return this.i18n.t('Avant la protection de la VM, ou VM sans niveau de service.'); }
    if (j.state === 'idle') { return this.i18n.t('Aucune sauvegarde ce jour-là ; le RPO visé reste tenu.'); }
    return this.i18n.t('Aucun point de restauration ce jour-là.');
  }

  choisir(i: number | null) {
    this.sel = this.sel === i ? null : i;
    this.jourChange.emit(this.sel);
  }
}

/** Frise agrégée d'un ensemble de VM : pour chaque jour, colonne empilée du nombre de VM par état (motif par
 *  état), détail du jour choisi. Jamais de liste VM par VM. */
@Component({
  selector: 'kt-frise-groupe',
  template: `
<div class="kt-fg" role="group" [attr.aria-label]="'État des VM sur les {0} derniers jours' | t: jours.length">
  <button type="button" *ngFor="let j of jours; let i = index" class="kt-col" [class.kt-sel]="i === sel"
          [attr.aria-pressed]="i === sel" [attr.aria-label]="aria(j)" [title]="aria(j)" (click)="sel = sel === i ? null : i">
    <span *ngFor="let e of pile" class="kt-seg" [ngClass]="'kt-s-' + e" [style.height.%]="part(j, e)"></span>
  </button>
</div>
<div class="kt-axe" aria-hidden="true">
  <span>{{ jours.length ? i18n.jour(jours[0].start) : '' }}</span>
  <span>{{ jours.length > 2 ? i18n.jour(jours[mi].start) : '' }}</span>
  <span>{{ 'aujourd\\'hui' | t }}</span>
</div>
<ul class="kt-leg">
  <li *ngFor="let e of legende"><span class="kt-sw" [ngClass]="'kt-s-' + e"></span>{{ court(e) }}</li>
</ul>
<div class="kt-jour" *ngIf="sel !== null && jours[sel] as j" aria-live="polite">
  <div class="kt-jour-titre"><b>{{ i18n.jour(j.start, true) }}</b>
    <span>{{ 'sur {0} VM' | t: total(j) }}</span>
    <button type="button" class="btn btn-sm btn-link kt-jour-x" (click)="sel = null">{{ 'Fermer' | t }}</button></div>
  <ul class="kt-cpt">
    <li *ngFor="let e of legende"><span class="kt-sw" [ngClass]="'kt-s-' + e"></span><b>{{ j[e] }}</b> {{ court(e) }}</li>
  </ul>
  <p class="kt-aide-txt">{{ (j.points > 1 ? '{0} points de restauration créés' : '{0} point de restauration créé') | t: j.points }}<ng-container *ngIf="j.failed"> · <span class="kt-danger">{{ (j.failed > 1 ? '{0} sauvegardes en échec' : '{0} sauvegarde en échec') | t: j.failed }}</span></ng-container></p>
</div>
<p class="kt-aide-txt" *ngIf="sel === null && jours.length">{{ 'Choisissez un jour pour voir le nombre de VM dans chaque état.' | t }}</p>`,
})
export class FriseGroupeComponent {
  @Input() jours: any[] = [];
  sel: number | null = null;
  /** de bas en haut : le défaut en haut de la colonne, là où l'œil le cherche */
  readonly pile = ['ok', 'idle', 'none', 'warn', 'ko'];
  readonly legende = ['ok', 'warn', 'ko', 'idle', 'none'];

  constructor(public i18n: I18nService) {}

  get mi(): number { return Math.floor((this.jours.length - 1) / 2); }
  total(j: any): number { return ETATS_JOUR.reduce((s, e) => s + (j[e] || 0), 0); }
  part(j: any, e: string): number { const t = this.total(j); return t ? 100 * (j[e] || 0) / t : 0; }
  court(e: string): string { return libelleCourt(this.i18n, e); }

  aria(j: any): string {
    return this.i18n.jour(j.start) + ' : ' + this.legende.filter(e => j[e]).map(e => `${j[e]} ${this.court(e)}`).join(', ');
  }
}
