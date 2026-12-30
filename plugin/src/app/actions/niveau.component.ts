import { Component, OnInit } from '@angular/core';
import { ActivatedRoute } from '@angular/router';
import { ApiService } from '../services/api.service';
import { I18nService } from '../services/i18n.service';
import { SdkService } from '../services/sdk.service';

const RANG: any = { bronze: 0, silver: 1, gold: 2, platinum: 3 };
const NOMS: any = { platinum: 'Platinum', gold: 'Gold', silver: 'Silver', bronze: 'Bronze' };

/** Menu de la VM › Niveau Platinum / Gold / Silver / Bronze (kastel) : rappel des valeurs du niveau choisi, niveau
 *  actuel de la VM, choix du PCA (Platinum : imposé ; Gold : proposé ; Silver et Bronze : non), baisse de niveau
 *  confirmée à part (les points au-delà de la nouvelle rétention seront supprimés), refus lisible. */
@Component({
  selector: 'kt-niveau-action',
  template: `
<div class="kt-modale">
  <div class="modal-body">
    <kt-erreur [message]="erreur"></kt-erreur>
    <span class="spinner spinner-inline" *ngIf="charge"></span>
    <ng-container *ngIf="!charge && v && !fait">
      <p class="kt-niv-tete">
        <kt-niveau [niveau]="n"></kt-niveau>
        <span>{{ 'pour {0}' | t: (h?.name || '—') }}</span>
      </p>
      <p class="kt-niv-actuel" *ngIf="h?.known !== false">
        <span class="k">{{ 'Niveau actuel' | t }}</span>
        <kt-niveau [niveau]="h?.level" [sla]="h?.sla?.name"></kt-niveau>
        <span class="kt-aide-txt" *ngIf="h?.sla_source">{{ source(h.sla_source) }}</span>
      </p>
      <div class="alert alert-info" role="alert" *ngIf="h?.known === false">
        <div class="alert-items"><div class="alert-item static">
          <div class="alert-icon-wrapper"><cds-icon class="alert-icon" shape="info-circle"></cds-icon></div>
          <span class="alert-text">{{ 'Cette VM n\\'est pas encore connue de kastel : le niveau s\\'appliquera après le prochain inventaire.' | t }}</span>
        </div></div>
      </div>
      <dl class="kt-valeurs">
        <dt>{{ 'RPO visé' | t }}</dt><dd>{{ v.rpo_hours * 3600 | duree }}</dd>
        <dt>{{ 'RTO visé' | t }}</dt><dd>{{ v.rto_hours * 3600 | duree }}</dd>
        <dt>{{ 'Sauvegarde' | t }}</dt><dd>{{ 'toutes les {0} h' | t: v.frequency_hours }}{{ v.app_consistency === 'required' ? ', ' + ('cohérence applicative exigée' | t) : v.app_consistency === 'preferred' ? ', ' + ('cohérence applicative si possible' | t) : '' }}</dd>
        <dt>{{ 'Rétention' | t }}</dt><dd>{{ retention() }}</dd>
        <dt>{{ 'Copie hors site' | t }}</dt><dd>{{ horsSite() }}</dd>
        <dt>{{ 'Test de restauration' | t }}</dt><dd>{{ v.verify_every_days ? ('tous les {0} j' | t: v.verify_every_days) : ('aucun' | t) }}{{ v.plan_test_days ? ' · ' + ('plan de reprise testé tous les {0} j' | t: v.plan_test_days) : '' }}</dd>
        <dt>{{ 'Dépôt' | t }}</dt><dd>{{ v.repository || ('dépôt par défaut' | t) }}</dd>
      </dl>
      <div class="kt-pca">
        <clr-checkbox-wrapper>
          <input type="checkbox" clrCheckbox id="kt-pca" name="pca" [(ngModel)]="pca" [disabled]="n === 'platinum' || !operateur" />
          <label for="kt-pca">{{ 'Plan de continuité d\\'activité (PCA) pour cette VM' | t }}</label>
        </clr-checkbox-wrapper>
        <div class="kt-aide-txt">{{ n === 'platinum' ? ('Compris dans le niveau Platinum.' | t) : n === 'gold' ? ('Proposé avec le niveau Gold ; décochez pour un PRA seul.' | t) : ('Non compris dans ce niveau ; cochez pour le demander quand même.' | t) }}</div>
      </div>
      <div class="alert alert-warning" role="alert" *ngIf="baisse">
        <div class="alert-items"><div class="alert-item static">
          <div class="alert-icon-wrapper"><cds-icon class="alert-icon" shape="exclamation-triangle"></cds-icon></div>
          <span class="alert-text"><b>{{ 'Les points de restauration au-delà de la rétention du nouveau niveau seront supprimés à la prochaine sauvegarde.' | t }}</b>
            {{ 'Baisse de niveau : réservée au rôle Administrateur.' | t }}</span>
        </div></div>
      </div>
      <clr-checkbox-wrapper class="kt-confirm" *ngIf="baisse">
        <input type="checkbox" clrCheckbox id="kt-baisse" name="baisse" [(ngModel)]="confirmeBaisse" />
        <label for="kt-baisse">{{ 'Je confirme la baisse de {0} vers {1} pour {2}.' | t: nom(h?.level) : nom(n) : (h?.name || '—') }}</label>
      </clr-checkbox-wrapper>
      <div class="alert alert-warning" role="alert" *ngIf="!operateur">
        <div class="alert-items"><div class="alert-item static">
          <div class="alert-icon-wrapper"><cds-icon class="alert-icon" shape="exclamation-triangle"></cds-icon></div>
          <span class="alert-text">{{ 'Votre rôle kastel ({0}) ne permet pas de changer le niveau : il faut le privilège Kastel.Operate sur la VM.' | t: (ctx?.role_label | t) }}</span>
        </div></div>
      </div>
    </ng-container>
    <div class="alert alert-success" role="alert" *ngIf="fait">
      <div class="alert-items"><div class="alert-item static">
        <div class="alert-icon-wrapper"><cds-icon class="alert-icon" shape="check-circle"></cds-icon></div>
        <span class="alert-text">{{ 'Niveau {0} appliqué à {1} ; étiquettes kastel-sla mises à jour ({2}).' | t: nom(n) : (h?.name || '—') : (fait.sync?.tags_changed ?? 0) }}</span>
      </div></div>
    </div>
  </div>
  <div class="modal-footer">
    <button class="btn btn-outline" (click)="fermer()">{{ (fait ? 'FERMER' : 'ANNULER') | t }}</button>
    <button class="btn btn-primary" *ngIf="!fait" [disabled]="!v || occupe || !operateur || (baisse && !confirmeBaisse)" (click)="appliquer()">{{ 'APPLIQUER' | t }}</button>
  </div>
</div>`,
})
export class NiveauActionComponent implements OnInit {
  n = 'gold';
  v: any = null;
  h: any = null;
  ctx: any = null;
  pca = false;
  charge = true;
  occupe = false;
  erreur = '';
  fait: any = null;
  confirmeBaisse = false;
  baisseServeur = false;

  constructor(private api: ApiService, private sdk: SdkService, private i18n: I18nService, private route: ActivatedRoute) {}

  get operateur(): boolean { return !!this.ctx && (this.ctx.role === 'operator' || this.ctx.role === 'admin'); }
  get baisse(): boolean {
    const a = this.h?.level;
    return this.baisseServeur || (!!a && RANG[a] !== undefined && RANG[this.n] < RANG[a]);
  }

  async ngOnInit() {
    this.n = this.route.snapshot.paramMap.get('n') || 'gold';
    if (RANG[this.n] === undefined) { this.n = 'gold'; }
    this.sdk.titre(this.i18n.t('Niveau de service kastel') + ' — ' + NOMS[this.n]);
    this.pca = this.n === 'platinum' || this.n === 'gold';
    try {
      const [niveaux, ctx, h] = await Promise.all([this.api.get('/levels'), this.api.get('/context'),
        this.api.get('/history', { urn: this.sdk.objet(), days: 1, tz: new Date().getTimezoneOffset() })]);
      this.v = (niveaux || []).find((x: any) => x.id === this.n) || null;
      this.ctx = ctx;
      this.h = h;
      if (h?.known && h.direct_level === this.n && h.pca && this.n !== 'platinum') { this.pca = !!h.pca.requested; }
    } catch (e: any) { this.erreur = e.message; }
    this.charge = false;
  }

  nom(n: string | null | undefined): string { return n && NOMS[n] ? NOMS[n] : this.i18n.t('aucun'); }

  source(s: string): string {
    if (s === 'VM') { return this.i18n.t('affecté à la VM'); }
    const m = /^(étiquette|dossier|exception) (.*)$/.exec(s);
    return m ? this.i18n.t(m[1]) + ' ' + m[2] : s;
  }

  retention(): string {
    const v = this.v;
    let s = this.i18n.t('{0} jours', v.retention_days);
    if (v.keep_monthly) { s += ' + ' + this.i18n.t('{0} mensuelles', v.keep_monthly); }
    if (v.keep_yearly) { s += ' + ' + this.i18n.t('{0} annuelles', v.keep_yearly); }
    return s;
  }

  horsSite(): string {
    const v = this.v;
    if (!v.offsite_every_days) { return this.i18n.t('non'); }
    let s = v.offsite_every_days === 1 ? this.i18n.t('chaque jour') : this.i18n.t('tous les {0} j', v.offsite_every_days);
    if (v.offsite_immutable) { s += ', ' + this.i18n.t('immuable'); }
    if (v.offsite_repository) { s += ' — ' + v.offsite_repository; }
    return s;
  }

  async appliquer() {
    this.occupe = true;
    this.erreur = '';
    const corps: any = { urn: this.sdk.objet(), level: this.n, pca: this.n === 'platinum' ? true : this.pca };
    if (this.baisse && this.confirmeBaisse) { corps.confirm_lower = true; }
    try {
      this.fait = await this.api.post('/level', corps);
    } catch (e: any) {
      if (e.statut === 409 && /^baisse de niveau/.test(e.message || '')) {
        this.baisseServeur = true;          // niveau plus bas que l'actuel : confirmation à cocher, puis Appliquer
      } else if (e.statut === 403) {
        this.erreur = this.i18n.t('Refusé : {0}', this.i18n.serveur(e.message));
      } else { this.erreur = e.message; }
    }
    this.occupe = false;
  }

  fermer() { this.sdk.fermer(this.fait ? { ok: true } : null); }
}
