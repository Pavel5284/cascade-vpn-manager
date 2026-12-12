# Fix 0.1.5 — Windows Electron renderer connection

## Symptom

`electron-vite dev` reports `http://localhost:5173/`, but Electron logs `ERR_CONNECTION_REFUSED`.

## Cause addressed

On Windows, `localhost` may resolve to IPv6 loopback (`::1`) while one of the processes uses IPv4 (`127.0.0.1`), or the reverse. Vite documents this hostname/address mismatch.

## Changes

- The renderer Vite server now binds explicitly to `127.0.0.1:5173`.
- `strictPort: true` prevents Vite from silently selecting another port while Electron expects 5173.
- The Electron main process normalizes a dev URL using `localhost` to `127.0.0.1` and logs rejected `loadURL` promises.
- Production file loading remains unchanged.

## Windows verification

After replacing the project files, run:

```powershell
npm run dev
```

The Vite output should show `http://127.0.0.1:5173/`. If port 5173 is already occupied, Vite now exits clearly instead of choosing a different port. Close the process using that port, then retry.
