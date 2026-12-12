# Build fixes — 0.1.2

Applied TypeScript fixes for diagnostics reported by `npm run build`:

1. `monitor.ts`: cast the net socket error to `NodeJS.ErrnoException` before reading `code`.
2. `sshService.ts`: declare the `hostVerifier` input as `string`. `ssh2` documents that `hostHash` causes this callback to receive a hex-encoded hash string.
3. `store.ts`: bind only SQLite-supported scalar values; serialize cascade settings separately as JSON.
4. `App.tsx`: narrow MAIN/AUX before reading their statuses; explicitly type the UUID state as `string`.
5. `builders.test.ts`: assert the known first test inbound as present under `noUncheckedIndexedAccess`.

Local verification performed in the build workspace:

- TypeScript/TSX syntax transpilation: 22 files, 0 syntax diagnostics.
- `node:sqlite` named-parameter insert/select smoke test: passed.

A complete `tsc --noEmit`, Vitest run, and Electron build were not run because npm dependency installation timed out in this environment. Run `npm run build` and `npm test` on the Windows development machine to confirm against the exact installed dependency versions.
