import { Injectable, Pipe, PipeTransform } from '@angular/core';
import { SdkService } from './sdk.service';
import { Dictionnaire } from './dictionnaire';
import { EN, EN_MOTIFS } from './i18n-en';

/** Textes de l'interface : rédigés en français, traduits en anglais (i18n-en.ts) selon la langue du vSphere
 *  Client. Paramètres {0}, {1}… Les valeurs d'état renvoyées par le serveur (« réussie », « vérifié »…) passent par
 *  la même table. */
@Injectable({ providedIn: 'root' })
export class I18nService {
  readonly langue: string;
  private dico: Dictionnaire | null = null;
  constructor(sdk: SdkService) {
    this.langue = sdk.langue();
    document.documentElement.lang = this.langue;
  }

  t(fr: string, ...p: any[]): string {
    let s = this.langue === 'fr' ? fr : (EN[fr] ?? fr);
    p.forEach((v, i) => s = s.split('{' + i + '}').join(String(v)));
    return s;
  }

  /** Dictionnaire des textes du serveur (erreurs, alertes), servi à côté de la page ; chargé avant le premier affichage.
   *  S'il manque, ces textes restent en français et le plugin fonctionne. */
  async charger(): Promise<void> {
    if (this.langue === 'fr') { return; }
    try {
      const r = await fetch(new URL('i18n/en.json', document.baseURI).toString(), { credentials: 'same-origin' });
      if (r.ok) { this.dico = new Dictionnaire(await r.json()); }
    } catch { /* textes du serveur laissés en français */ }
  }

  get locale(): string { return this.langue === 'fr' ? 'fr-FR' : 'en-GB'; }

  /** « il y a 3 h », « 3 h ago » (secondes UTC). */
  depuis(sec: number | null | undefined): string {
    if (!sec) { return '—'; }
    const d = Math.round(Date.now() / 1000 - sec);
    const rtf = new Intl.RelativeTimeFormat(this.langue, { numeric: 'auto', style: 'long' });
    if (Math.abs(d) < 60) { return rtf.format(0, 'second'); }
    if (Math.abs(d) < 3600) { return rtf.format(-Math.round(d / 60), 'minute'); }
    if (Math.abs(d) < 86400) { return rtf.format(-Math.round(d / 3600), 'hour'); }
    return rtf.format(-Math.round(d / 86400), 'day');
  }

  /** Jour local (secondes UTC du début du jour) : court « mar. 15 déc. » ou long « mardi 15 décembre 2026 ». */
  jour(sec: number, long = false): string {
    const o: Intl.DateTimeFormatOptions = long ? { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' }
      : { weekday: 'short', day: 'numeric', month: 'short' };
    return new Date(sec * 1000).toLocaleDateString(this.locale, o);
  }

  heure(sec: number): string {
    return new Date(sec * 1000).toLocaleTimeString(this.locale, { hour: '2-digit', minute: '2-digit' });
  }

  /** Texte renvoyé par le serveur (contrôles de la note de conformité, erreurs, alertes) : entrée exacte, motifs à
   *  valeurs (minutes rendues en durée lisible), sinon dictionnaire de l'interface web. */
  serveur(fr: string | null | undefined): string {
    if (!fr) { return ''; }
    if (EN[fr] !== undefined) { return this.t(fr); }
    for (const [re, gabarit] of EN_MOTIFS) {
      const m = re.exec(fr);
      if (m) {
        const v = m.slice(1).map((g, i) => (gabarit.minutes || []).includes(i) ? this.duree(Number(g) * 60) : g);
        return this.t(gabarit.fr, ...v);
      }
    }
    return this.dico?.traduire(fr) ?? fr;
  }

  /** Durée lisible (RPO) : « 2 h 05 min », « 3 j 4 h ». */
  duree(sec: number | null | undefined): string {
    if (sec === null || sec === undefined || isNaN(sec)) { return '—'; }
    const s = Math.max(0, Math.round(sec));
    const j = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
    const u = this.langue === 'fr' ? { j: 'j', h: 'h', m: 'min', s: 's' } : { j: 'd', h: 'h', m: 'min', s: 's' };
    if (j) { return `${j} ${u.j} ${h} ${u.h}`; }
    if (h) { return `${h} ${u.h} ${String(m).padStart(2, '0')} ${u.m}`; }
    if (m) { return `${m} ${u.m}`; }
    return `${s} ${u.s}`;
  }
}

@Pipe({ name: 't' })
export class TPipe implements PipeTransform {
  constructor(private i: I18nService) {}
  transform(fr: string | null | undefined, ...p: any[]): string { return fr === null || fr === undefined ? '—' : this.i.t(fr, ...p); }
}

/** Texte construit par le serveur (erreur, alerte, motif de refus). */
@Pipe({ name: 'serveur' })
export class ServeurPipe implements PipeTransform {
  constructor(private i: I18nService) {}
  transform(fr: string | null | undefined): string { return this.i.serveur(fr); }
}

/** Journal de session : chaque ligne traduite sans son horodatage (comme K.tLines de l'interface web). */
@Pipe({ name: 'serveur_lignes' })
export class ServeurLignesPipe implements PipeTransform {
  constructor(private i: I18nService) {}
  transform(texte: string | null | undefined): string {
    return (texte || '').split('\n').map(l => {
      const m = /^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:,\d+)? )?(.*)$/.exec(l);
      return m ? (m[1] || '') + this.i.serveur(m[2]) : l;
    }).join('\n');
  }
}

@Pipe({ name: 'octets' })
export class OctetsPipe implements PipeTransform {
  constructor(private i: I18nService) {}
  transform(v: number | null | undefined, dec = 2): string {
    if (v === null || v === undefined || isNaN(v)) { return '—'; }
    const u = this.i.langue === 'fr' ? ['o', 'Ko', 'Mo', 'Go', 'To', 'Po'] : ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
    let i = 0; let x = v;
    while (x >= 1024 && i < u.length - 1) { x /= 1024; i++; }
    return x.toLocaleString(this.i.langue === 'fr' ? 'fr-FR' : 'en-US', { maximumFractionDigits: i ? dec : 0 }) +
      ' ' + u[i];
  }
}

@Pipe({ name: 'duree' })
export class DureePipe implements PipeTransform {
  constructor(private i: I18nService) {}
  transform(v: number | null | undefined): string { return this.i.duree(v); }
}

@Pipe({ name: 'date_vc' })
export class DateVcPipe implements PipeTransform {
  constructor(private sdk: SdkService) {}
  transform(v: number | string | null | undefined): string {
    if (v === null || v === undefined || v === '') { return '—'; }
    const ms = typeof v === 'number' ? (v < 1e11 ? v * 1000 : v) : Date.parse(v);
    return isNaN(ms) ? String(v) : this.sdk.formaterDate(ms);
  }
}
