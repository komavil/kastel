import { Component, ElementRef, Input, OnDestroy, OnInit, ViewChild } from '@angular/core';
import { Subscription } from 'rxjs';
import { ApiService } from '../services/api.service';
import { I18nService } from '../services/i18n.service';
import { SdkService } from '../services/sdk.service';

/** Onglet « Situation » de la vue globale : tâches (en cours avec progression, en attente, échecs des 24 dernières
 *  heures), application (version, vérification et mise à jour de l'appliance, réservées à l'administrateur, avec
 *  confirmation par le nom de la machine), bouton « Ouvrir kastel », schéma de l'infrastructure de sauvegarde
 *  (composant commun infra-view.js, détail au clic). */
@Component({
  selector: 'kt-situation',
  template: `
<div class="kt-sit">
  <section class="card kt-sit-c">
    <div class="card-header">{{ 'Tâches' | t }}</div>
    <div class="card-block">
      <kt-erreur [message]="erreurJobs"></kt-erreur>
      <span class="spinner spinner-inline" *ngIf="!jobs && !erreurJobs"></span>
      <ng-container *ngIf="jobs">
        <div class="kt-cpts">
          <span><b>{{ jobs.running.length }}</b>{{ 'en cours' | t }}</span>
          <span><b>{{ jobs.queued.length }}</b>{{ 'en attente' | t }}</span>
          <span [class.kt-danger]="(jobs.counts_24h['échec'] || 0) > 0"><b>{{ jobs.counts_24h['échec'] || 0 }}</b>{{ ((jobs.counts_24h['échec'] || 0) > 1 ? 'échecs sur 24 h' : 'échec sur 24 h') | t }}</span>
          <span><b>{{ jobs.counts_24h['réussie'] || 0 }}</b>{{ ((jobs.counts_24h['réussie'] || 0) > 1 ? 'réussies sur 24 h' : 'réussie sur 24 h') | t }}</span>
        </div>
        <p class="kt-aide-txt" *ngIf="!jobs.running.length && !jobs.queued.length && !jobs.failed.length">{{ 'Aucune tâche en cours ni en attente, aucun échec sur 24 h.' | t }}</p>
        <ul class="kt-taches" *ngIf="jobs.running.length">
          <li *ngFor="let s of jobs.running">
            <div class="kt-t-l"><cds-icon shape="sync" size="16"></cds-icon><b>{{ s.target_name }}</b><span>{{ s.kind | t }}</span><span class="kt-aide-txt">{{ 'depuis {0}' | t: ((now - (s.started || s.created)) | duree) }}</span></div>
            <div class="progress-block kt-t-p"><div class="progress" [class.loop]="!s.progress"><progress max="100" [value]="pct(s)" [attr.aria-label]="s.target_name"></progress></div><span>{{ pct(s) }} %</span></div>
          </li>
        </ul>
        <ng-container *ngIf="jobs.queued.length">
          <div class="kt-t-titre">{{ 'En attente' | t }}</div>
          <ul class="kt-taches kt-compact">
            <li *ngFor="let s of jobs.queued.slice(0, 5)"><cds-icon shape="circle" size="16"></cds-icon><b>{{ s.target_name }}</b><span>{{ s.kind | t }}</span></li>
          </ul>
          <p class="kt-aide-txt" *ngIf="jobs.queued.length > 5">{{ 'et {0} autres' | t: (jobs.queued.length - 5) }}</p>
        </ng-container>
        <ng-container *ngIf="jobs.failed.length">
          <div class="kt-t-titre">{{ 'Échecs des dernières 24 h' | t }}</div>
          <ul class="kt-taches kt-compact">
            <li *ngFor="let s of jobs.failed.slice(0, 5)" class="kt-echec">
              <cds-icon shape="exclamation-circle" [attr.solid]="true" size="16" class="kt-danger"></cds-icon>
              <b>{{ s.target_name }}</b><span>{{ s.kind | t }}</span><span class="kt-aide-txt">{{ (s.ended || s.created) | date_vc }}</span>
              <span class="kt-err" *ngIf="s.error" [title]="s.error | serveur">{{ s.error | serveur }}</span>
            </li>
          </ul>
        </ng-container>
      </ng-container>
    </div>
  </section>

  <section class="card kt-sit-c">
    <div class="card-header">{{ 'Application' | t }}</div>
    <div class="card-block">
      <kt-erreur [message]="erreurMaj"></kt-erreur>
      <ng-container *ngIf="maj">
        <div class="kt-nv">
          <span class="k">{{ 'Version' | t }}</span><span>kastel {{ maj.version }}</span>
          <span class="k">{{ 'Machine' | t }}</span><span class="kt-mono">{{ maj.hostname }}</span>
          <span class="k">{{ 'Système immuable' | t }}</span><span>{{ (maj.immutable ? 'actif' : 'non') | t }}</span>
          <ng-container *ngIf="verif">
            <span class="k">{{ 'Dernière version' | t }}</span>
            <span *ngIf="verif.nouvelle" class="kt-alerte"><cds-icon shape="exclamation-triangle" [attr.solid]="true" size="16"></cds-icon> {{ '{0} disponible' | t: verif.nouvelle }}</span>
            <span *ngIf="!verif.nouvelle && !verif.code" class="kt-ok"><cds-icon shape="check-circle" [attr.solid]="true" size="16"></cds-icon> {{ 'à jour ({0})' | t: (verif.courante || maj.version) }}</span>
            <span *ngIf="verif.code" class="kt-danger">{{ 'Vérification en échec : {0}' | t: ((verif.erreur | serveur) || '?') }}</span>
          </ng-container>
          <ng-container *ngIf="suivi?.debut">
            <span class="k">{{ 'Dernière mise à jour' | t }}</span>
            <span>{{ etatMaj() }} — {{ suivi.debut | date_vc }}{{ suivi.par ? ' · ' + suivi.par : '' }}</span>
          </ng-container>
        </div>
        <p class="kt-aide-txt" *ngIf="!maj.immutable">{{ 'Installation sans système immuable : la mise à jour se fait dans l\\'interface de kastel.' | t }}</p>
        <p class="kt-aide-txt" *ngIf="maj.immutable && !admin">{{ 'Vérification et mise à jour réservées au rôle Administrateur (Kastel.Admin).' | t }}</p>
        <p class="kt-aide-txt" *ngIf="maj.immutable && admin && maj.update_allowed === false">{{ 'Mise à jour depuis le plugin désactivée : l\\'activer dans kastel (Réglages, plugin du vSphere Client).' | t }}</p>
        <p class="kt-aide-txt" *ngIf="peutVerifier && !verif">{{ '« Vérifier » cherche les versions publiées ; « Mettre à jour » s\\'active quand une version plus récente existe.' | t }}</p>
        <p class="alert-text kt-ok" *ngIf="ecrite">{{ 'Nouvelle version écrite : elle démarre au prochain redémarrage de l\\'appliance.' | t }}</p>
        <p class="kt-aide-txt" *ngIf="verif?.en_attente?.length">{{ '{0} : en attente de redémarrage ou de validation. Une seule image à la fois.' | t: verif.en_attente.join(', ') }}</p>
        <div class="kt-actions">
          <button class="btn btn-sm btn-outline" [disabled]="!peutVerifier || occupe" (click)="verifier()">{{ 'VÉRIFIER' | t }}</button>
          <button class="btn btn-sm btn-primary" [disabled]="!maj.can_update || !verif?.nouvelle || verif?.en_attente?.length || occupe || enCours" (click)="ouvrirConfirmation()">{{ 'METTRE À JOUR' | t }}</button>
          <button class="btn btn-sm btn-outline" [disabled]="!urlKastel" (click)="ouvrirKastel()"><cds-icon shape="pop-out"></cds-icon> {{ 'OUVRIR KASTEL' | t }}</button>
        </div>
        <p class="kt-aide-txt" *ngIf="!urlKastel">{{ 'Adresse de l\\'interface de kastel inconnue : réenregistrez le plugin depuis kastel.' | t }}</p>
      </ng-container>
    </div>
  </section>

  <section class="card kt-sit-l">
    <div class="card-header">{{ 'Infrastructure de sauvegarde' | t }}</div>
    <div class="card-block">
      <kt-erreur [message]="erreurInfra"></kt-erreur>
      <span class="spinner spinner-inline" *ngIf="!infra && !erreurInfra"></span>
      <div #vueInfra id="kt-infra"></div>
    </div>
  </section>
</div>

<clr-modal [(clrModalOpen)]="confirmation" [clrModalClosable]="!occupe" clrModalSize="md">
  <h3 class="modal-title">{{ 'Installer {0}' | t: etapeTexte }}</h3>
  <div class="modal-body">
    <p *ngIf="verif?.etapes?.length > 1">{{ 'Mise à jour en {0} étapes, une image et un redémarrage à la fois ; celle-ci est la première. Après le redémarrage, vérifier de nouveau pour la suivante.' | t: verif.etapes.length }}</p>
    <p>{{ 'L\\'image {0} est téléchargée depuis la source officielle, sa signature est vérifiée, puis elle est écrite dans son emplacement libre du système immuable de {1}.' | t: etapeTexte : (maj?.hostname || '') }}</p>
    <p><b>{{ 'Au prochain redémarrage, l\\'appliance redémarre sur la nouvelle image ; si elle ne démarre pas saine, retour automatique à la version actuelle.' | t }}</b></p>
    <p>{{ 'Refusée tant que des sessions sont en cours.' | t }}</p>
    <form clrForm clrLayout="vertical" (ngSubmit)="lancer()">
      <clr-input-container>
        <label>{{ 'Pour confirmer, saisissez le nom de la machine : {0}' | t: (maj?.hostname || '') }}</label>
        <input clrInput name="confirm" [(ngModel)]="saisie" autocomplete="off" spellcheck="false" class="kt-large" />
      </clr-input-container>
      <clr-input-container>
        <label>{{ 'Mot de passe de l\\'appliance' | t }}</label>
        <input clrInput type="password" name="secret" [(ngModel)]="mdp" autocomplete="off" class="kt-large" />
      </clr-input-container>
    </form>
    <kt-erreur [message]="erreurLancer"></kt-erreur>
  </div>
  <div class="modal-footer">
    <button type="button" class="btn btn-outline" [disabled]="occupe" (click)="confirmation = false">{{ 'ANNULER' | t }}</button>
    <button type="button" class="btn btn-danger" [disabled]="saisie !== maj?.hostname || !mdp || occupe" (click)="lancer()">{{ 'METTRE À JOUR' | t }}</button>
  </div>
</clr-modal>`,
})
export class SituationComponent implements OnInit, OnDestroy {
  @Input() ctx: any = null;
  jobs: any = null;
  mdp = '';
  maj: any = null;
  verif: any = null;
  suivi: any = null;
  infra: any = null;
  erreurJobs = '';
  erreurMaj = '';
  erreurInfra = '';
  erreurLancer = '';
  occupe = false;
  confirmation = false;
  saisie = '';
  now = Date.now() / 1000;
  private el: HTMLElement | null = null;
  private theme = 'light';
  private abonnement: Subscription | null = null;
  private minuterie: any = null;
  private minuterieMaj: any = null;

  @ViewChild('vueInfra') set vueInfra(r: ElementRef<HTMLElement> | undefined) {
    this.el = r ? r.nativeElement : null;
    this.dessiner();
  }

  constructor(private api: ApiService, private sdk: SdkService, private i18n: I18nService) {}

  get admin(): boolean { return this.ctx?.role === 'admin'; }
  get peutVerifier(): boolean { return !!this.maj?.immutable && this.admin && this.maj?.update_allowed !== false; }
  get enCours(): boolean { return this.suivi?.etat === 'active' || this.suivi?.etat === 'activating'; }
  get ecrite(): boolean { return !!this.suivi?.debut && !this.enCours && this.suivi?.resultat === 'success'; }
  /** Adresse de l'interface : https uniquement (jamais un autre schéma, même renvoyé par le serveur). */
  get urlKastel(): string | null {
    const u = this.ctx?.kastel_url;
    return typeof u === 'string' && /^https:\/\/[^\s/]+\//.test(u) ? u : null;
  }

  ngOnInit() {
    this.abonnement = this.sdk.theme$.subscribe(t => { this.theme = t; this.dessiner(); });
    this.charger();
  }

  ngOnDestroy() {
    this.abonnement?.unsubscribe();
    clearTimeout(this.minuterie);
    clearTimeout(this.minuterieMaj);
  }

  /** Lecture complète (onglet ouvert, Actualiser) ; les tâches sont relues toutes les 15 s. */
  async charger() {
    await Promise.all([this.chargerJobs(), this.chargerMaj(), this.chargerInfra()]);
  }

  async chargerJobs() {
    clearTimeout(this.minuterie);
    try {
      this.jobs = await this.api.get('/jobs');
      this.now = this.jobs.now || Date.now() / 1000;
      this.erreurJobs = '';
    } catch (e: any) { this.erreurJobs = e.message; }
    this.minuterie = setTimeout(() => { if (!document.hidden) { this.chargerJobs(); } }, 15000);
  }

  async chargerMaj() {
    try {
      this.maj = await this.api.get('/update');
      this.suivi = this.maj.last || null;
      this.erreurMaj = '';
      if (this.enCours) { this.suivre(); }
    } catch (e: any) { this.erreurMaj = e.message; }
  }

  async chargerInfra() {
    try {
      this.infra = await this.api.get('/infrastructure', { lang: this.i18n.langue === 'en' ? 'en' : 'fr' });
      this.erreurInfra = '';
    } catch (e: any) { this.erreurInfra = e.message; }
    this.dessiner();
  }

  private dessiner() {
    const vue = (window as any).InfraView;
    if (!this.el || !this.infra || !vue) { return; }
    vue.render(this.el, this.infra, this.i18n.langue === 'en' ? 'en' : 'fr', this.theme === 'dark' ? 'dark' : 'light');
  }

  pct(s: any): number { return Math.round((s.progress || 0) * 100); }

  /** Première étape du chemin de mise à jour : « socle 0.0.2 » ou « kastel 0.6.3 ». */
  get etapeTexte(): string {
    const e = this.verif?.etapes?.[0];
    return e ? `${e.couche === 'socle' ? this.i18n.t('socle') : 'kastel'} ${e.vers}` : '';
  }

  etatMaj(): string {
    if (this.enCours) { return this.i18n.t('écriture de la nouvelle image…'); }
    if (this.suivi?.resultat === 'success') { return this.i18n.t('terminée'); }
    return this.i18n.t('en échec ({0})', this.suivi?.resultat || '?');
  }

  async verifier() {
    this.occupe = true;
    this.erreurMaj = '';
    try { this.verif = await this.api.post('/update/check'); } catch (e: any) { this.erreurMaj = e.message; }
    this.occupe = false;
  }

  ouvrirConfirmation() {
    this.saisie = '';
    this.mdp = '';
    this.erreurLancer = '';
    this.confirmation = true;
  }

  async lancer() {
    if (this.saisie !== this.maj?.hostname || !this.mdp || this.occupe) { return; }
    this.occupe = true;
    this.erreurLancer = '';
    try {
      await this.api.post('/update', { confirm: this.saisie, secret: this.mdp, couche: this.verif?.etapes?.[0]?.couche || null });
      this.confirmation = false;
      this.suivi = { debut: Math.round(Date.now() / 1000), etat: 'activating' };
      this.suivre();
    } catch (e: any) { this.erreurLancer = e.message; }
    this.mdp = '';
    this.occupe = false;
  }

  private suivre() {
    clearTimeout(this.minuterieMaj);
    this.minuterieMaj = setTimeout(async () => {
      try { this.suivi = await this.api.get('/update/status'); } catch (e: any) { this.erreurMaj = e.message; return; }
      if (this.enCours) { this.suivre(); }
    }, 3000);
  }

  ouvrirKastel() {
    const u = this.urlKastel;
    if (u) { window.open(u, '_blank', 'noopener,noreferrer'); }
  }
}
