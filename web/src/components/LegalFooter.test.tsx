import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, describe, expect, it, vi } from 'vitest';
import ky from '../ky-ui/brand-build.json';
import krotri from '../ky-ui/brand-build-krotri.json';

afterEach(() => { vi.doUnmock('../ky-ui/brand-build.json'); vi.resetModules(); });

describe('legal footer', () => {
  for (const [profile, build] of [['Ky', ky], ['Krotri', krotri]] as const) {
    it(`renders only the selected ${profile} build's exact operator and legal links`, async () => {
      vi.resetModules();
      vi.doMock('../ky-ui/brand-build.json', () => ({ default: build }));
      const { LegalFooter } = await import('./LegalFooter');
      const html = renderToStaticMarkup(<LegalFooter />);
      expect(html).toContain(`<p class="ky-legal-line">${build.strings.operatorLine}</p>`);
      if (profile === 'Krotri') {
        expect(build.strings.operatorLine).toBe('Krotri, built on Ky\u00a0Technologies.');
        expect(html).toContain(`<a href="${krotri.legal.eula}" target="_blank" rel="noopener noreferrer">EULA</a>`);
        expect(html).toContain(`<a href="${krotri.legal.privacy}" target="_blank" rel="noopener noreferrer">Privacy Policy</a>`);
        expect(html.indexOf('ky-legal-links')).toBeLessThan(html.indexOf('ky-legal-line'));
      } else {
        expect(html).not.toContain('<a ');
        expect(html).not.toContain('krotri.com');
      }
    });
  }
  it("boxes the code-not-verified notice under the operator line only when asked", async () => {
    vi.resetModules();
    vi.doMock('../ky-ui/brand-build.json', () => ({ default: krotri }));
    const { LegalFooter } = await import('./LegalFooter');
    const { CODE_NOTICE } = await import('../brand');
    expect(renderToStaticMarkup(<LegalFooter />)).not.toContain('role="note"');
    const html = renderToStaticMarkup(<LegalFooter notice />);
    expect(html).toContain(`<p class="ky-code-notice" role="note">${CODE_NOTICE.replaceAll("'", '&#x27;')}</p>`);
    expect(html.indexOf('ky-legal-line')).toBeLessThan(html.indexOf('ky-code-notice'));
  });
});