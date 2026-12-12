# Архитектурные решения

## 2026-12-06 · Начальная реализация MVP

- **Electron + React + TypeScript.** Main owns SSH, storage, deployment and host operations. Renderer has no direct Node.js access.
- **Narrow IPC.** `contextBridge` exposes only named methods; IPC inputs are parsed by Zod and events are checked against the current BrowserWindow.
- **SSH2.** Use the JS `ssh2` library instead of launching the local OpenSSH client so the app can pin host keys and use explicit timeouts.
- **TOFU.** First handshake deliberately rejects the key after capturing its SHA-256 fingerprint. The user confirms it before password authentication.
- **Secrets.** Electron asynchronous `safeStorage` encrypts secret blobs. No plaintext fallback to disk is allowed. When OS encryption is unavailable or Electron selects Linux `basic_text`, credentials are session-only; only removal of previously encrypted blobs is written in that state.
- **Built-in `node:sqlite` + JSON.** SQLite stores server metadata, events, metrics and cascade profile using Electron 45 bundled Node.js 24.23 `node:sqlite`; app preferences remain in JSON. Encrypted secrets are stored separately. This avoids `better-sqlite3` native ABI rebuilds and the Windows Visual Studio C++ toolchain requirement. SQLite is experimental in upstream Node.js, so this choice is isolated in `Store` and should be revisited if the runtime API changes.
- **Pure builders.** AUX Xray JSON, MAIN routing JSON, hardening text and VLESS link are deterministic pure functions and have focused unit tests.
- **Incremental scope.** The first package implements the app foundation and carefully bounded server operations. It does not claim that the complete cascade deploy or 3x-ui integration is working.
- **3x-ui adapter deferred.** The project does not call a guessed endpoint to overwrite the Xray template. Current API notes identify documented read operations, but a verified version-specific write route and payload are required before implementation.

## Safety notes

- SSH password/root authentication remains enabled as requested by the product specification.
- The SSH port is derived from `SSH_CLIENT`, rather than assumed to be 22.
- An allow rule for that port is added before UFW is enabled.
- MAIN and AUX role-specific VPN allow rules are prepared before UFW is enabled; AUX inbound is limited to the selected MAIN IP.
- SSH drop-in changes are rolled back if the script fails or the new connection check does not pass.
- Automatic reboot is not enabled. The UI reports a pending reboot; full resumable reboot orchestration remains unimplemented.

## 2026-12-06 · Устранение ошибки установки на Windows

- **Убран `better-sqlite3`.** На Windows `electron-builder install-app-deps` пытался собрать его через `node-gyp`, но у пользователя отсутствовали Visual Studio C++ Build Tools.
- **Используется `node:sqlite`.** Electron 45.6.1 включает Node.js 24.23.0, где модуль `node:sqlite` доступен без отдельного npm-пакета.
- **Удалён `postinstall`.** `npm install` больше не инициирует пересборку нативного SQLite-модуля.

## 2026-12-06 · Поддержка номинальных 1-GiB VPS и SWAP

- Linux `MemTotal` не равен объёму тарифа: часть памяти зарезервирована ядром/гипервизором. Preflight допускает минимум 900 MiB видимой RAM для тарифа 1 GiB и всегда показывает SWAP отдельно; SWAP не засчитывается как физическая RAM.
- Размер диска проверяется по блочным устройствам через `lsblk` в десятичных GB, root FS и свободное место отображаются отдельно в GiB. Если родительский диск скрыт гипервизором, root FS от 8 GiB используется только как warning-level оценка.
- SWAP создаётся только по явному действию в Preflight или после подтверждения харденинга. Используется уникальный `/swapfile-cascade`, не перезаписываются существующие swap-разделы/файлы. Требуется не менее 1.2 GiB свободного места.
