import build from '../ky-ui/brand-build.json';
import { CODE_NOTICE } from '../brand';

const brand: Pick<typeof build, 'strings'> & { legal?: { eula: string; privacy: string } } = build;

/**
 * EULA · Privacy Policy (Krotri only), the operator line, then the "Code not verified" notice boxed
 * under it (`.ky-code-notice`). The hosted (Krotri) build shows the notice on every page, as
 * KyCalendar, KyMessages and KyPost do; the Ky build only where `notice` is set.
 */
export function LegalFooter({ notice = false }: { notice?: boolean }) {
  return (
    <footer className="ky-legal-footer">
      {brand.legal && <div className="ky-legal-links">
        <a href={brand.legal.eula} target="_blank" rel="noopener noreferrer">EULA</a>
        <span aria-hidden="true">·</span>
        <a href={brand.legal.privacy} target="_blank" rel="noopener noreferrer">Privacy Policy</a>
      </div>}
      <p className="ky-legal-line">{brand.strings.operatorLine}</p>
      {(brand.legal || notice) && <p className="ky-code-notice" role="note">{CODE_NOTICE}</p>}
    </footer>
  );
}
