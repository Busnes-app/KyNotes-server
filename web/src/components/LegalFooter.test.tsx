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
  it('shows the notice on every Krotri page, after the line', async () => {
    vi.resetModules();
    vi.doMock('../ky-ui/brand-build.json', () => ({ default: krotri }));
    vi.doMock('../ky-ui/brand.json', async () => ({ default: (await import('../ky-ui/brand-krotri.json')).default }));
    const { LegalFooter } = await import('./LegalFooter');
    for (const html of [renderToStaticMarkup(<LegalFooter />), renderToStaticMarkup(<LegalFooter notice />)]) {
      expect(html).toBe('<footer class="ky-legal-footer"><div class="ky-legal-links">'
        + `<a href="${krotri.legal.eula}" target="_blank" rel="noopener noreferrer">EULA</a><span aria-hidden="true">·</span>`
        + `<a href="${krotri.legal.privacy}" target="_blank" rel="noopener noreferrer">Privacy Policy</a></div>`
        + `<p class="ky-legal-line">${krotri.strings.operatorLine}</p>`
        + '<p class="ky-code-notice" role="note">Code not verified: you&#x27;re trusting Krotri&#x27;s server for this page.</p></footer>');
      expect(html).not.toMatch(/Status|Support/);
    }
    vi.doUnmock('../ky-ui/brand.json');
  });

  it('shows the notice in the Ky build only when asked', async () => {
    vi.resetModules();
    vi.doMock('../ky-ui/brand-build.json', () => ({ default: ky }));
    const { LegalFooter } = await import('./LegalFooter');
    expect(renderToStaticMarkup(<LegalFooter />)).toBe('<footer class="ky-legal-footer"><p class="ky-legal-line">Built on Ky Technologies.</p></footer>');
    expect(renderToStaticMarkup(<LegalFooter notice />)).toBe('<footer class="ky-legal-footer"><p class="ky-legal-line">Built on Ky Technologies.</p>'
      + '<p class="ky-code-notice" role="note">Code not verified: you&#x27;re trusting Ky&#x27;s server for this page.</p></footer>');
  });
});
