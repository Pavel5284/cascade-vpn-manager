# Electron startup fix — 0.1.3

Electron 42+ no longer downloads its binary during `npm install`. `electron-vite` 6.0.0 still resolves the runtime through `node_modules/electron/path.txt`, and reports `Error: Electron uninstall` when that file has not been created.

Changes:

- Added `ensure:electron`: `npx --no-install install-electron --no`.
- `dev`, `preview`, `dist`, `dist:win`, `dist:linux`, and `dist:mac` now run this step before launching Electron or packaging.
- Bumped application version to `0.1.3`.

On the first launch this downloads the Electron runtime from the configured Electron download source. If the download fails, check network access to GitHub Releases or configure an Electron mirror, then retry `npm run ensure:electron`.

References: Electron breaking changes for v42, section “electron no longer downloads itself via postinstall script”; electron-vite issue #904 documents the missing `path.txt` incompatibility.
