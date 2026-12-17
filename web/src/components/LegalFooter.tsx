import build from '../ky-ui/brand-build.json';
import { CODE_NOTICE } from '../brand';

const brand: Pick<typeof build, 'strings'> & { legal?: { eula: string; privacy: string } } = build;

/** `notice`: the hosted build's "Code not verified" notice, boxed under the operator line (`.ky-code-notice`). */
export function LegalFooter({ notice = false }: { notice?: boolean }) {
  return (
    <footer className="ky-legal-footer">
      {brand.legal && <div className="ky-legal-links">
        <a href={brand.legal.eula} target="_blank" rel="noopener noreferrer">EULA</a>
        <span aria-hidden="true">·</span>
        <a href={brand.legal.privacy} target="_blank" rel="noopener noreferrer">Privacy Policy</a>
      </div>}
      <p className="ky-legal-line">{brand.strings.operatorLine}</p>
      {notice && <p className="ky-code-notice" role="note">{CODE_NOTICE}</p>}
    </footer>
  );
}
