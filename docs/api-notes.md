# API notes: Xray and 3x-ui

These notes record the pinned API contract used by Cascade VPN Manager 0.1.7. The app still validates responses at runtime and must be rechecked when changing the pinned 3x-ui tag.

## 3x-ui v3.12.0

All panel API calls are made through a loopback SSH forward; the panel listener is bound to `127.0.0.1`. The random `webBasePath` is stored only with encrypted app secrets.

The adapter uses the following documented routes:

- `GET /csrf-token` before `POST /login`, and another `GET /csrf-token` after login/session rotation.
- `GET /panel/api/server/getXrayVersion` to retrieve the available Xray release tags.
- `POST /panel/api/server/installXray/:version` to install the exact selected version.
- `GET /panel/api/inbounds/list` and `POST /panel/api/inbounds/add`. `settings`, `streamSettings`, and `sniffing` are sent as nested JSON values.
- `POST /panel/api/xray/` to retrieve the Xray template. Its `obj.xraySetting` may be a JSON string or object.
- `POST /panel/api/xray/update` with form fields `xraySetting` and `outboundTestUrl`.
- `POST /panel/api/server/restartXrayService` after structural changes.
- `GET /panel/api/server/getConfigJson` to verify the assembled config.
- `POST /panel/api/setting/all` then `POST /panel/api/setting/update` with the full settings object and `subEnable: false`; read settings again after restarting 3x-ui.

All response envelopes are checked for `success`, HTTP failures are surfaced, and the adapter handles session cookies and the CSRF header. Unknown/unsupported response shapes stop the deployment; there is no fallback to unverified endpoints.

Official references:

- https://github.com/MHSanaei/3x-ui/blob/v3.12.0/docs/content/docs/en/reference/api/settings.mdx
- https://github.com/MHSanaei/3x-ui/blob/main/frontend/src/pages/api-docs/endpoints.ts
- https://github.com/MHSanaei/3x-ui/wiki/Configuration
- https://github.com/MHSanaei/3x-ui

## Xray

- AUX is installed using the official XTLS/Xray-install script with an explicit tag (`v26.11.9`), not an unpinned latest build.
- The AUX config is sent through SSH stdin via a quoted heredoc. The REALITY private key is not included in a base64 command argument or remote process command-line.
- File permissions are `root:xray` `0640`, directory `root:xray` `0750`; the upstream installer runs Xray with a non-root `xray` service user.
- The generated config is checked on the target server with `xray run -test -config ...` before service restart.
- MAIN Xray is installed via the pinned 3x-ui API and version verified against the exact tag.
- VLESS inbound JSON uses `settings.users`, `decryption: "none"`; the 3x-ui database/API model may expose the user list as `clients`, so the verifier accepts either representation.
- VLESS outbound uses flattened `settings.address`, `port`, `id`, `encryption`, `flow`.
- Current Xray docs use REALITY `target` on the server side and `password` for the peer public-key field.
- Xray's current transport key is `method`; current 3x-ui normalizes `method` to its persisted `network` field. The application currently uses the panel's `network: "raw"` representation for panel inbounds/outbounds and verifies the active assembled form.

Official references:

- https://github.com/XTLS/Xray-core
- https://github.com/XTLS/Xray-install
- https://xtls.github.io/en/config/inbounds/vless.html
- https://xtls.github.io/en/config/outbounds/vless.html
- https://xtls.github.io/en/config/transport.html
