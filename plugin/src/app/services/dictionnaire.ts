/** Dictionnaire de l'interface web de kastel (static/i18n/en.json) : textes exacts, puis motifs dont les groupes sont
 *  traduits à leur tour. Même méthode que K.t (server/kastel/static/app.js). */
export interface Dico { exact: { [fr: string]: string }; patterns: [string, string][]; }

export class Dictionnaire {
  private exact: { [fr: string]: string };
  private motifs: [RegExp, string][] = [];

  constructor(d: Dico) {
    this.exact = d.exact || {};
    for (const [src, sortie] of d.patterns || []) {
      try { this.motifs.push([new RegExp('^(?:' + src + ')$'), sortie]); } catch { /* motif refusé par ce navigateur */ }
    }
  }

  /** Traduction, ou null si rien ne traduit le texte. */
  traduire(texte: string, prof = 0): string | null {
    const s = texte.trim();
    if (Object.prototype.hasOwnProperty.call(this.exact, s)) { return this.exact[s]; }
    if (prof > 3 || !/[A-Za-zÀ-ÿ]/.test(s)) { return null; }
    for (const [re, sortie] of this.motifs) {
      const m = re.exec(s);
      if (m) {
        return sortie.replace(/\{(\d+)\}/g, (_, i) => {
          const g = m[+i];
          if (g === undefined) { return ''; }
          const t = this.traduire(g, prof + 1);
          return t === null ? g : g.replace(g.trim(), () => t);
        });
      }
    }
    return null;
  }
}
