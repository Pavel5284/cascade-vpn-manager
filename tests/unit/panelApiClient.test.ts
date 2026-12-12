import { afterEach, describe, expect, it, vi } from 'vitest';
import { PanelApiClient } from '../../src/main/services/panelApiClient';

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('PanelApiClient inbound enable endpoint', () => {
  it.each([true, false])('uses the dedicated setEnable endpoint for enable=%s', async (enabled) => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ success: true, msg: 'ok' }), {
      status: 200,
      headers: { 'content-type': 'application/json' }
    }));
    vi.stubGlobal('fetch', fetchMock);

    const api = new PanelApiClient('http://127.0.0.1:2053', 'test-base-path', 'user', 'password');
    await api.setInboundEnabled(42, enabled);

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, options] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe('http://127.0.0.1:2053/test-base-path/panel/api/inbounds/setEnable/42');
    expect(options.method).toBe('POST');
    expect(options.body).toBe(JSON.stringify({ enable: enabled }));
  });

  it('rejects invalid inbound IDs before sending a request', async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    const api = new PanelApiClient('http://127.0.0.1:2053', 'test-base-path', 'user', 'password');

    await expect(api.setInboundEnabled(0, true)).rejects.toThrow(/некорректный ID/);
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe('PanelApiClient managed VLESS flow migration', () => {
  it('reads client IPs grouped by panel GUID with numeric timestamps', async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({
      success: true,
      obj: { 'panel-guid': { 'cascade-first': [{ ip: '203.0.113.7', timestamp: 1_700_000_000 }] } }
    }), { status: 200, headers: { 'content-type': 'application/json' } }));
    vi.stubGlobal('fetch', fetchMock);
    const api = new PanelApiClient('http://127.0.0.1:2053', 'test-base-path', 'user', 'password');

    const result = await api.getClientIpsByGuid();
    expect(result['cascade-first']).toEqual([
      { ip: '203.0.113.7', time: '', node: '', timestamp: 1_700_000_000 }
    ]);
    const [url, options] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe('http://127.0.0.1:2053/test-base-path/panel/api/clients/clientIpsByGuid');
    expect(options.method).toBe('POST');
  });

  it('reads a managed client record and its inbound attachments', async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({
      success: true,
      obj: { client: { id: 42, uuid: 'client-uuid', email: 'cascade-first', flow: '' }, inboundIds: [7] }
    }), { status: 200, headers: { 'content-type': 'application/json' } }));
    vi.stubGlobal('fetch', fetchMock);
    const api = new PanelApiClient('http://127.0.0.1:2053', 'test-base-path', 'user', 'password');

    const result = await api.getClientByEmail('cascade-first');
    expect(result.client.id).toBe(42);
    expect(result.client.uuid).toBe('client-uuid');
    expect(result.inboundIds).toEqual([7]);
    expect(fetchMock).toHaveBeenCalledWith(
      'http://127.0.0.1:2053/test-base-path/panel/api/clients/get/cascade-first',
      expect.objectContaining({ method: 'GET' })
    );
  });

  it('rejects a client response that has a numeric database id but no VLESS UUID', async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({
      success: true,
      obj: { client: { id: 42, email: 'cascade-first' }, inboundIds: [7] }
    }), { status: 200, headers: { 'content-type': 'application/json' } }));
    vi.stubGlobal('fetch', fetchMock);
    const api = new PanelApiClient('http://127.0.0.1:2053', 'test-base-path', 'user', 'password');

    await expect(api.getClientByEmail('cascade-first')).rejects.toThrow(/без поля uuid/);
  });

  it('updates only the Vision flow and scopes it to one 3x-ui inbound', async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ success: true, msg: 'ok' }), {
      status: 200, headers: { 'content-type': 'application/json' }
    }));
    vi.stubGlobal('fetch', fetchMock);
    const api = new PanelApiClient('http://127.0.0.1:2053', 'test-base-path', 'user', 'password');
    await api.updateClientFlow('cascade-first', 7, 'xtls-rprx-vision');

    const [url, options] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe('http://127.0.0.1:2053/test-base-path/panel/api/clients/update/cascade-first?inboundIds=7');
    expect(options.method).toBe('POST');
    expect(options.body).toBe(JSON.stringify({ flow: 'xtls-rprx-vision' }));
  });

  it('uses an empty flow string to restore a previously unset flow', async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ success: true, msg: 'ok' }), {
      status: 200, headers: { 'content-type': 'application/json' }
    }));
    vi.stubGlobal('fetch', fetchMock);
    const api = new PanelApiClient('http://127.0.0.1:2053', 'test-base-path', 'user', 'password');
    await api.updateClientFlow('cascade-first', 7, '');

    const [url, options] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe('http://127.0.0.1:2053/test-base-path/panel/api/clients/update/cascade-first?inboundIds=7');
    expect(options.body).toBe(JSON.stringify({ flow: '' }));
  });

  it('rejects invalid email or inbound ID before sending a client-flow update', async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    const api = new PanelApiClient('http://127.0.0.1:2053', 'test-base-path', 'user', 'password');

    await expect(api.updateClientFlow('', 7, 'xtls-rprx-vision')).rejects.toThrow(/email/);
    await expect(api.updateClientFlow('cascade-first', 0, 'xtls-rprx-vision')).rejects.toThrow(/ID inbound/);
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
