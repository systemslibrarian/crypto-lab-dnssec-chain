import { defineConfig, configDefaults } from 'vitest/config';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

// base must match the GitHub Pages project subpath:
// https://systemslibrarian.github.io/crypto-lab-dnssec-chain/
export default defineConfig({
  build: { target: 'es2022' },
  worker: { format: 'es' as const },
  plugins: [
    // The Challenge runs student Python in the page. Both files it needs come from this
    // site: the Python runtime and the take-home kit, which is built from python/.
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'dnssec-chain-python-kit.zip', prefix: 'dnssec-chain-python-kit' }),
  ],
  base: '/crypto-lab-dnssec-chain/',
  test: {
    // Colocated unit tests only; keep the Playwright specs in e2e/ out of the
    // Vitest run so they are never collected as unit tests.
    include: ['src/**/*.test.ts'],
    exclude: [...configDefaults.exclude, 'e2e/**'],
  },
});
