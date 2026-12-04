import { spawn } from 'node:child_process';
import { setTimeout } from 'node:timers/promises';
import { preview } from 'vite';

// This exercises the embedded Krotri artifact with local API state, not hosted tenant admission.
const backend = spawn('bash', ['e2e/server.sh'], { stdio: 'inherit' });
let frontend;
const close = () => { frontend?.httpServer.close(); backend.kill('SIGTERM'); };
for (const signal of ['SIGTERM', 'SIGINT']) process.on(signal, close);
backend.on('exit', code => { frontend?.httpServer.close(); process.exit(code ?? 1); });
backend.on('error', error => { console.error(error); close(); process.exitCode = 1; });
try {
  let response;
  for (let attempt = 0; attempt < 1200; attempt++) {
    response = await fetch('http://127.0.0.1:18080/').catch(() => null);
    if (response?.ok) break;
    await setTimeout(100);
  }
  if (!response?.ok) throw new Error('Disposable Notes backend did not become ready');
  const csp = response.headers.get('content-security-policy');
  if (!csp) throw new Error('Production Content Security Policy is missing');
  frontend = await preview({
    build: { outDir: '../internal/web/hosted/dist' },
    preview: {
      host: '127.0.0.1', port: 18081, strictPort: true,
      headers: { 'Content-Security-Policy': csp, 'Cache-Control': 'no-store' },
      proxy: { '/api': 'http://127.0.0.1:18080' },
    },
  });
} catch (error) { console.error(error); close(); process.exitCode = 1; }
