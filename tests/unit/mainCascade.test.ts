import { describe, expect, it } from 'vitest';
import {
  assertManagedInboundCompatible,
  assertManagedInboundIdentityCompatible,
  buildVisionCompatibleClientInboundUpdate,
  verifyManagedClientRuntimeFlow,
  buildAuxOutbound,
  buildClientInbound,
  mergeMainAuxOutbound,
  verifyMainAuxOutbound
} from '@main/builders/mainCascade';

describe('MAIN Stage 2 builders', () => {
  const expectedAux = {
    host: '203.0.113.20',
    port: 443,
    uuid: '11111111-1111-4111-8111-111111111111',
    publicKey: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
    shortId: '0123456789abcdef',
    sni: 'www.microsoft.com'
  };

  it('creates the managed client inbound disabled when requested', () => {
    const inbound = buildClientInbound({
      port: 443,
      uuid: '22222222-2222-4222-8222-222222222222',
      privateKey: 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB',
      shortId: 'fedcba9876543210',
      sni: 'www.microsoft.com',
      enabled: false
    });

    expect(inbound.enable).toBe(false);
    expect((inbound.streamSettings as Record<string, unknown>).network).toBe('tcp');
  });

  it('adds the AUX outbound without changing routing, DNS or inbound sections', () => {
    const current = {
      inbounds: [{ tag: 'existing-inbound', port: 8443 }],
      outbounds: [{ tag: 'direct', protocol: 'freedom' }],
      routing: { domainStrategy: 'AsIs', rules: [{ outboundTag: 'direct' }] },
      dns: { servers: ['9.9.9.9'] }
    };
    const result = mergeMainAuxOutbound(current, buildAuxOutbound(expectedAux));

    expect(result).not.toBe(current);
    expect(result.inbounds).toEqual(current.inbounds);
    expect(result.routing).toEqual(current.routing);
    expect(result.dns).toEqual(current.dns);
    expect((result.outbounds as Array<Record<string, unknown>>).filter((item) => item.tag === 'aux')).toHaveLength(1);
    expect(current.outbounds).toHaveLength(1);
  });

  it('replaces exactly one previously managed AUX outbound on repeat runs', () => {
    const first = mergeMainAuxOutbound(
      { outbounds: [{ tag: 'direct', protocol: 'freedom' }] },
      buildAuxOutbound(expectedAux)
    );
    const second = mergeMainAuxOutbound(first, buildAuxOutbound({ ...expectedAux, host: '203.0.113.21' }));
    const aux = (second.outbounds as Array<Record<string, unknown>>).filter((item) => item.tag === 'aux');

    expect(aux).toHaveLength(1);
    expect((aux[0]?.settings as Record<string, unknown>).address).toBe('203.0.113.21');
  });

  it('rejects ambiguous duplicate AUX tags', () => {
    expect(() => mergeMainAuxOutbound({
      outbounds: [{ tag: 'aux' }, { tag: 'aux' }]
    }, buildAuxOutbound(expectedAux))).toThrow(/несколько outbound/);
  });

  it('verifies the persisted AUX outbound values', () => {
    const config = mergeMainAuxOutbound({}, buildAuxOutbound(expectedAux));
    expect(() => verifyMainAuxOutbound(config, expectedAux)).not.toThrow();
    expect(() => verifyMainAuxOutbound(config, { ...expectedAux, host: '203.0.113.99' })).toThrow(/не совпадают/);
  });

  it('switches only the AUX host while keeping the Reality credentials and rejecting the old host', () => {
    const newAux = { ...expectedAux, host: '203.0.113.21' };
    const current = mergeMainAuxOutbound({ outbounds: [{ tag: 'direct' }] }, buildAuxOutbound(expectedAux));
    const switched = mergeMainAuxOutbound(current, buildAuxOutbound(newAux));
    const aux = (switched.outbounds as Array<Record<string, unknown>>).find((item) => item.tag === 'aux')!;
    const settings = aux.settings as Record<string, unknown>;
    const stream = aux.streamSettings as Record<string, unknown>;
    const reality = stream.realitySettings as Record<string, unknown>;

    expect(settings.address).toBe(newAux.host);
    expect(settings.id).toBe(expectedAux.uuid);
    expect(stream.security).toBe('reality');
    expect(reality.password).toBe(expectedAux.publicKey);
    expect(reality.shortId).toBe(expectedAux.shortId);
    expect(reality.serverName).toBe(expectedAux.sni);
    expect(() => verifyMainAuxOutbound(switched, newAux)).not.toThrow();
    expect(() => verifyMainAuxOutbound(switched, expectedAux)).toThrow(/не совпадают/);
    expect(() => verifyMainAuxOutbound(current, newAux)).toThrow(/не совпадают/);
  });

  it('accepts clients when Xray exposes an empty users array and inherits the inbound-level flow', () => {
    const inbound = buildClientInbound({
      port: 443,
      uuid: '22222222-2222-4222-8222-222222222222',
      privateKey: 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB',
      shortId: 'fedcba9876543210',
      sni: 'www.microsoft.com',
      enabled: false
    });
    inbound.settings = JSON.stringify({
      decryption: 'none',
      users: [],
      clients: JSON.stringify([{ id: '22222222-2222-4222-8222-222222222222' }]),
      flow: 'xtls-rprx-vision'
    });
    expect(() => assertManagedInboundCompatible(inbound, {
      port: 443, uuid: '22222222-2222-4222-8222-222222222222',
      privateKey: 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB',
      shortId: 'fedcba9876543210', sni: 'www.microsoft.com', enabled: false
    })).not.toThrow();
  });

  it('migrates legacy RAW Reality inbound to TCP without changing secrets or other settings', () => {
    const inbound = buildClientInbound({
      port: 443,
      uuid: '22222222-2222-4222-8222-222222222222',
      privateKey: 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB',
      shortId: 'fedcba9876543210',
      sni: 'www.microsoft.com',
      enabled: false
    });
    inbound.streamSettings = { ...(inbound.streamSettings as Record<string, unknown>), network: 'raw' };
    inbound.settings = { clients: [{ id: '22222222-2222-4222-8222-222222222222' }], decryption: 'none' };
    const expected = {
      port: 443, uuid: '22222222-2222-4222-8222-222222222222',
      privateKey: 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB',
      shortId: 'fedcba9876543210', sni: 'www.microsoft.com', enabled: false
    };
    expect(() => assertManagedInboundIdentityCompatible(inbound, expected)).not.toThrow();
    const migrated = buildVisionCompatibleClientInboundUpdate(inbound);
    expect((migrated.streamSettings as Record<string, unknown>).network).toBe('tcp');
    expect((migrated.streamSettings as Record<string, unknown>).realitySettings).toEqual((inbound.streamSettings as Record<string, unknown>).realitySettings);
    expect(migrated.settings).toEqual(inbound.settings);
    expect(migrated.enable).toBe(false);
    const withVision = { ...migrated, settings: { clients: [{ id: expected.uuid, flow: 'xtls-rprx-vision' }], decryption: 'none' } };
    expect(() => assertManagedInboundCompatible(withVision, { ...expected, network: 'tcp' })).not.toThrow();
    expect(() => verifyManagedClientRuntimeFlow({ inbounds: [withVision] }, 443, expected.uuid)).not.toThrow();
  });

  it('requires the existing managed inbound to remain disabled during Stage 2', () => {
    const inbound = buildClientInbound({
      port: 443,
      uuid: '22222222-2222-4222-8222-222222222222',
      privateKey: 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB',
      shortId: 'fedcba9876543210',
      sni: 'www.microsoft.com',
      enabled: false
    });
    const expected = {
      port: 443,
      uuid: '22222222-2222-4222-8222-222222222222',
      privateKey: 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB',
      shortId: 'fedcba9876543210',
      sni: 'www.microsoft.com',
      enabled: false
    };

    expect(() => assertManagedInboundCompatible(inbound, expected)).not.toThrow();
    expect(() => assertManagedInboundCompatible({ ...inbound, enable: true }, expected)).toThrow(/enable=false/);
  });
});
