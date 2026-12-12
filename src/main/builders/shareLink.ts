export interface ShareLinkInput {
  uuid: string; host: string; port: number; publicKey: string; shortId: string; sni: string; remark: string;
}

export function buildVlessShareLink(input: ShareLinkInput): string {
  const params = new URLSearchParams({
    // firefox fingerprint is the one verified on the user's mobile network;
    // chrome failed the REALITY handshake there.
    type: 'tcp', encryption: 'none', security: 'reality', pbk: input.publicKey, fp: 'firefox',
    sni: input.sni, sid: input.shortId, spx: '/', flow: 'xtls-rprx-vision'
  });
  const host = input.host.includes(':') && !input.host.startsWith('[') ? `[${input.host}]` : input.host;
  return `vless://${input.uuid}@${host}:${input.port}?${params.toString()}#${encodeURIComponent(input.remark.trim() || 'cascade-client')}`;
}
