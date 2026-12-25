import { describe, expect, it } from 'vitest';
import { buildMainRouting, explainDomain } from '@main/builders/mainRouting';
import {
  buildAuxXrayConfig,
  buildAuxConfigApplyScript,
  replaceAuxInboundSni,
  serializeXrayConfig,
} from '@main/builders/xrayAux';
import { buildVlessShareLink } from '@main/builders/shareLink';
import {
  assertManagedInboundCompatible,
  buildClientInbound,
  replaceAuxOutboundSni,
  replaceManagedClientInboundSni,
  replaceManagedClientInboundTarget,
  verifyAssembledMainConfig,
} from '@main/builders/mainCascade';
import { buildSniProbeScript, parseSniProbeOutput } from '@main/builders/sniProbe';
import {
  buildFail2banConfig,
  buildHardeningScript,
  buildSshHardeningConfig,
  buildSysctlConfig,
} from '@main/builders/hardening';
import { buildEnsureSwapScript } from '@main/builders/swap';
import {
  buildAuxAllowNewMainScript,
  buildAuxFirewallSyncScript,
  buildAuxFirewallVerificationScript,
  buildAuxRemoveStaleMainScript,
  buildMainClientFirewallApplyScript,
  buildMainClientFirewallRollbackScript,
  buildMainClientFirewallVerificationScript,
} from '@main/builders/ufw';
import { buildAuxDirectE2eArgsScript, buildAuxDirectE2eScript, buildMainCascadeE2eScript } from '@main/builders/mainE2e';
import { expandIpv4Range } from '@main/services/sniScanner';
import {
  COVER_AUTO_DIR,
  buildCoverAutoAgentScript,
  buildCoverAutoAuxAccessProbeScript,
  buildCoverAutoAuxCleanupScript,
  buildCoverAutoAuxE2eScript,
  buildCoverAutoAuxHelperScript,
  buildCoverAutoAuxKeyScript,
  buildCoverAutoAuxSetupScript,
  buildCoverAutoConfig,
  buildCoverAutoEventScript,
  buildCoverAutoInstallScript,
  buildCoverAutoProbeScripts,
  buildCoverAutoStatusScript,
  buildCoverPoolBody,
  buildCoverPoolSyncScript,
  inferCoverAutoEventScope,
} from '@main/builders/coverAuto';
import {
  mergeMainTemplate,
  resolveManagedClientBaselineFlow,
  restoreStage3DnsBaseline,
} from '@main/builders/mainCascade';
import { assessVpsResources } from '@main/builders/resourceAssessment';
import { DEFAULT_CASCADE_SETTINGS, resolveCoverTargetCandidates } from '@shared/types';

describe('MAIN routing builder', () => {
  it('preserves security and routing priority', () => {
    const value = buildMainRouting({
      ...DEFAULT_CASCADE_SETTINGS,
      forceAuxDomains: ['special.ru'],
      forceDirectDomains: ['vk.com'],
    });
    const rules = value.rules as Array<Record<string, unknown>>;
    expect(value.domainStrategy).toBe('IPIfNonMatch');
    expect(rules[0]).toMatchObject({ inboundTag: ['api'], outboundTag: 'api' });
    expect(rules[1]).toMatchObject({ ip: ['geoip:private'], outboundTag: 'blocked' });
    expect(rules[2]).toMatchObject({ protocol: ['bittorrent'], outboundTag: 'blocked' });
    expect(rules[3]).toMatchObject({ network: 'udp', port: '53', outboundTag: 'direct' });
    expect(rules[4]).toMatchObject({ network: 'tcp', port: '53', outboundTag: 'direct' });
    expect(rules[5]).toMatchObject({ domain: ['domain:special.ru'], outboundTag: 'aux' });
    expect(rules).toContainEqual(
      expect.objectContaining({ domain: ['geosite:located-in-ru'], outboundTag: 'direct' }),
    );
    expect(rules.at(-1)).toMatchObject({ network: 'tcp,udp', outboundTag: 'aux' });
  });

  it('explains force-AUX before the Russian domain rule', () => {
    const settings = { ...DEFAULT_CASCADE_SETTINGS, forceAuxDomains: ['news.ru'] };
    expect(explainDomain('news.ru', settings).route).toBe('aux');
    expect(explainDomain('vk.com', settings).route).toBe('direct');
    expect(explainDomain('example.com', settings).route).toBe('aux');
  });
});

describe('MAIN client inbound builder', () => {
  it('keeps sniffed domains for routing only, like the working deployment', () => {
    const inbound = buildClientInbound({
      port: 443,
      uuid: 'client-uuid',
      privateKey: 'private',
      shortId: 'a1b2c3d4',
      sni: 'timeweb.com',
    });
    expect(inbound.sniffing).toMatchObject({
      enabled: true,
      destOverride: ['http', 'tls', 'quic'],
      routeOnly: true,
    });
    expect(inbound.streamSettings).toMatchObject({ network: 'tcp', security: 'reality' });
  });
});

describe('AUX Xray builder', () => {
  it('uses REALITY target and does not expose secrets in a second section', () => {
    const config = buildAuxXrayConfig({
      uuid: '11111111-1111-4111-8111-111111111111',
      port: 443,
      sni: 'www.microsoft.com',
      privateKey: 'PRIVATE_TEST_KEY',
      shortId: 'a1b2c3d4',
    });
    const inbound = (config.inbounds as Array<Record<string, any>>)[0]!;
    expect(inbound.settings).toMatchObject({
      users: [{ id: '11111111-1111-4111-8111-111111111111', flow: 'xtls-rprx-vision' }],
      decryption: 'none',
    });
    expect(inbound.streamSettings).toMatchObject({ method: 'raw', rawSettings: {}, security: 'reality' });
    expect(inbound.streamSettings.realitySettings).toMatchObject({
      target: 'www.microsoft.com:443',
      serverNames: ['www.microsoft.com'],
      privateKey: 'PRIVATE_TEST_KEY',
    });
    expect(serializeXrayConfig(config)).toContain('"target": "www.microsoft.com:443"');
  });

  it('transmits the private config through stdin heredoc, not base64 shell arguments', () => {
    const config = serializeXrayConfig(
      buildAuxXrayConfig({
        uuid: '11111111-1111-4111-8111-111111111111',
        port: 443,
        sni: 'www.microsoft.com',
        privateKey: 'PRIVATE_TEST_KEY',
        shortId: 'a1b2c3d4',
      }),
    );
    const script = buildAuxConfigApplyScript(config, 443);
    expect(script).toContain('cat > "$tmp_config" <<\'CASCADE_AUX_XRAY_CONFIG_EOF_8F31C7\'');
    expect(script).toContain('PRIVATE_TEST_KEY');
    expect(script).toContain('chown root:xray "$tmp_config"');
    expect(script).toContain('rm -rf -- "$tmp_config_dir"');
    expect(script).toContain('tmp_config_dir=$(mktemp -d /usr/local/etc/xray/.cascade-config.XXXXXX)');
    expect(script).toContain('tmp_config="$tmp_config_dir/config.json"');
    expect(script).toContain('rmdir "$tmp_config_dir"');
    expect(script).toContain('xray run -test -format=json -config "$tmp_config"');
    expect(script).toContain('-format=json');
    expect(script).toContain("CURRENT_STEP='validate-xray-config'");
    expect(script).toContain('CASCADE_FAILED_STEP=%s');
    expect(script).toContain('CASCADE_EXIT_CODE=%s');
    expect(script).toContain("echo 'CASCADE_AUX_CONFIG_APPLY_OK=1'");
    expect(script).toContain('for attempt in $(seq 1 30)');
    expect(script).toContain('ss -H -ltn "sport = :443"');
    expect(script).toContain('journalctl -u xray -n 40 --no-pager');
    expect(script).not.toContain('ss -ltnH | awk');
    expect(script).not.toContain('mktemp /usr/local/etc/xray/config.json.XXXXXX');
    expect(script).not.toContain('base64 -d');
    expect(() => buildAuxConfigApplyScript(config, 70000)).toThrow(/порт Xray AUX/);
  });
});

describe('SNI probe and managed configuration updates', () => {
  it('builds a read-only TLS 1.3, h2 and certificate verification probe', () => {
    const script = buildSniProbeScript('Yandex.ru');
    expect(script).toContain('openssl s_client');
    expect(script).toContain('-tls1_3 -alpn h2');
    expect(script).toContain('-verify_return_error -verify_hostname "$host"');
    expect(script).toContain('rm -f "$probe_file"');
    expect(script).not.toContain('systemctl');
    expect(script).toContain('for attempt in 1 2 3');
    expect(script).toContain('SNI_PROBE_SUCCESS_COUNT');
    expect(() => buildSniProbeScript('https://example.com/path')).toThrow(/доменное имя/);
    expect(() => buildSniProbeScript('localhost')).toThrow(/доменное имя/);
    expect(() => buildSniProbeScript('203.0.113.10')).toThrow(/доменное имя/);
    expect(() => buildSniProbeScript("example.com'; touch /tmp/pwn; '")).toThrow(/доменное имя/);
  });

  it('accepts an SNI only when DNS, TLS 1.3, h2 and the certificate are verified', () => {
    const output = [
      'SNI_PROBE_DNS=203.0.113.10,2001:db8::10',
      'SNI_PROBE_TLS=TLSv1.3',
      'SNI_PROBE_ALPN=h2',
      'SNI_PROBE_VERIFY=Verify return code: 0 (ok)',
      'SNI_PROBE_SUBJECT=CN = example.com',
      'SNI_PROBE_ISSUER=CN = Example CA',
      'SNI_PROBE_NOT_AFTER=Dec 31 23:59:59 2027 GMT',
      'SNI_PROBE_LATENCY_MS=84',
      'SNI_PROBE_LATENCY_SAMPLES=81,84,90',
      'SNI_PROBE_SUCCESS_COUNT=3',
      'SNI_PROBE_ATTEMPT_COUNT=3',
      'SNI_PROBE_EXIT=0',
      'SNI_PROBE_DIAGNOSTICS=',
    ].join('\n');
    const result = parseSniProbeOutput({
      serverId: 'server-id',
      serverLabel: 'AUX',
      sni: 'example.com',
      output,
      checkedAt: 123,
    });
    expect(result).toMatchObject({
      ok: true,
      tlsVersion: 'TLSv1.3',
      alpn: 'h2',
      certificateVerified: true,
      latencyMs: 84,
      latencySamplesMs: [81, 84, 90],
      successCount: 3,
      attemptCount: 3,
      checkedAt: 123,
    });
    const failed = parseSniProbeOutput({
      serverId: 'server-id',
      serverLabel: 'MAIN',
      sni: 'example.com',
      output:
        'SNI_PROBE_DNS=203.0.113.10\nSNI_PROBE_TLS=TLSv1.2\nSNI_PROBE_ALPN=http/1.1\nSNI_PROBE_VERIFY=Verify return code: 62 (hostname mismatch)',
    });
    expect(failed.ok).toBe(false);
    expect(failed.message).toContain('TLS 1.3');
    expect(failed.message).toContain('ALPN h2');
    expect(failed.message).toContain('сертификата');
    const intermittent = parseSniProbeOutput({
      serverId: 'server-id',
      serverLabel: 'AUX',
      sni: 'example.com',
      output: [
        'SNI_PROBE_DNS=203.0.113.10',
        'SNI_PROBE_TLS=TLSv1.3',
        'SNI_PROBE_ALPN=h2',
        'SNI_PROBE_VERIFY=Verify return code: 0 (ok)',
        'SNI_PROBE_SUBJECT=CN = example.com',
        'SNI_PROBE_NOT_AFTER=Dec 31 23:59:59 2027 GMT',
        'SNI_PROBE_LATENCY_MS=90',
        'SNI_PROBE_LATENCY_SAMPLES=81,90,110',
        'SNI_PROBE_SUCCESS_COUNT=2',
        'SNI_PROBE_ATTEMPT_COUNT=3',
        'SNI_PROBE_EXIT=0',
      ].join('\n'),
    });
    expect(intermittent.ok).toBe(false);
    expect(intermittent.message).toContain('2/3');
  });

  it('changes only the managed AUX inbound SNI and preserves its Reality keys', () => {
    const original = buildAuxXrayConfig({
      uuid: 'aux-uuid',
      port: 443,
      sni: 'old.example.com',
      privateKey: 'PRIVATE',
      shortId: 'a1b2c3d4',
    });
    const changed = replaceAuxInboundSni(original, 'new.example.com');
    const inbound = (changed.inbounds as Array<Record<string, any>>)[0]!;
    expect(inbound.streamSettings.realitySettings).toMatchObject({
      target: 'new.example.com:443',
      serverNames: ['new.example.com'],
      privateKey: 'PRIVATE',
      shortIds: ['a1b2c3d4'],
    });
    expect((original.inbounds as Array<Record<string, any>>)[0]!.streamSettings.realitySettings.target).toBe(
      'old.example.com:443',
    );
  });

  it('changes only the managed MAIN AUX outbound SNI', () => {
    const original = {
      outbounds: [
        {
          tag: 'aux',
          protocol: 'vless',
          settings: { address: '203.0.113.20', port: 443 },
          streamSettings: {
            network: 'raw',
            security: 'reality',
            realitySettings: {
              serverName: 'old.example.com',
              password: 'PUB',
              shortId: 'a1b2c3d4',
              fingerprint: 'chrome',
            },
          },
        },
      ],
    };
    const changed = replaceAuxOutboundSni(original, 'new.example.com');
    const outbound = (changed.outbounds as Array<Record<string, any>>)[0]!;
    expect(outbound.streamSettings.realitySettings).toMatchObject({
      serverName: 'new.example.com',
      password: 'PUB',
      shortId: 'a1b2c3d4',
    });
    expect(
      (original.outbounds as Array<Record<string, any>>)[0]!.streamSettings.realitySettings.serverName,
    ).toBe('old.example.com');
  });

  it('changes only the managed MAIN client inbound target and serverNames', () => {
    const original = {
      remark: 'Cascade VPN Manager',
      port: 443,
      protocol: 'vless',
      streamSettings: {
        network: 'raw',
        security: 'reality',
        realitySettings: {
          privateKey: 'PRIVATE',
          target: 'old.example.com:443',
          serverNames: ['old.example.com'],
          shortIds: ['a1b2c3d4'],
        },
      },
    };
    const changed = replaceManagedClientInboundSni(original, 'new.example.com');
    expect(changed.streamSettings).toMatchObject({
      realitySettings: {
        privateKey: 'PRIVATE',
        target: 'new.example.com:443',
        serverNames: ['new.example.com'],
        shortIds: ['a1b2c3d4'],
      },
    });
    expect((original.streamSettings as Record<string, any>).realitySettings.target).toBe(
      'old.example.com:443',
    );
  });
});

describe('VLESS share link builder', () => {
  it('encodes Reality parameters and remark', () => {
    const link = buildVlessShareLink({
      uuid: '11111111-1111-4111-8111-111111111111',
      host: '203.0.113.10',
      port: 443,
      publicKey: 'PUBLIC_KEY',
      shortId: 'a1b2c3d4',
      sni: 'www.microsoft.com',
      remark: 'Test node',
    });
    expect(link).toContain('vless://11111111-1111-4111-8111-111111111111@203.0.113.10:443?');
    expect(link).toContain('security=reality');
    expect(link).toContain('encryption=none');
    expect(link).toContain('fp=firefox');
    expect(link).toContain('flow=xtls-rprx-vision');
    expect(link.endsWith('#Test%20node')).toBe(true);
  });
});

describe('Ubuntu hardening builders', () => {
  it('keeps password root SSH and does not disable forwarding', () => {
    const config = buildSshHardeningConfig();
    expect(config).toContain('PasswordAuthentication yes');
    expect(config).toContain('PermitRootLogin yes');
    expect(config).toContain('MaxAuthTries 3');
    expect(config).toContain('AllowTcpForwarding yes');
    expect(config).not.toContain('AllowTcpForwarding no');
  });

  it('sets fail2ban to systemd/normal and maxretry 3', () => {
    const config = buildFail2banConfig();
    expect(config).toContain('backend = systemd');
    expect(config).toContain('maxretry = 3');
    expect(config).toContain('mode = normal');
    expect(config).toContain('bantime.maxtime = 1w');
  });

  it('waits for the Fail2ban control socket to answer before querying the sshd jail', () => {
    const script = buildHardeningScript('198.51.100.11', 'aux', 1443);
    const restartIndex = script.indexOf('systemctl restart fail2ban');
    const pingIndex = script.indexOf('fail2ban-client ping');
    const jailStatusIndex = script.indexOf('fail2ban-client status sshd');
    expect(restartIndex).toBeGreaterThanOrEqual(0);
    expect(pingIndex).toBeGreaterThan(restartIndex);
    expect(jailStatusIndex).toBeGreaterThan(pingIndex);
    expect(script).toContain('for attempt in $(seq 1 30)');
    expect(script).toContain('Fail2ban не ответил на ping за 30 секунд');
    expect(script).toContain('journalctl -u fail2ban -n 60 --no-pager');
  });

  it('does not enable forwarding or change rp_filter', () => {
    const config = buildSysctlConfig();
    expect(config).toContain('net.ipv4.tcp_syncookies = 1');
    expect(config).not.toMatch(/ip_forward|rp_filter/);
  });

  it('reads the SSH server port from SSH_CONNECTION and parses SSH_CLIENT as three fields', () => {
    const script = buildHardeningScript('198.51.100.11', 'aux', 1443);
    expect(script).toContain('SSH_CONNECTION:-');
    expect(script).toContain('SSH_CLIENT:-');
    expect(script).toContain('NF >= 4 { print $4; exit }');
    expect(script).toContain('NF >= 3 { print $3; exit }');
    expect(script).toContain('ADMIN_IP=');
    expect(script).toContain('Не удалось определить реальный SSH-порт из SSH_CONNECTION или SSH_CLIENT');
    expect(script).toContain('ss -ltnH 2>/dev/null');
  });

  it('opens SSH before UFW enable and restricts AUX inbound to MAIN', () => {
    const script = buildHardeningScript('198.51.100.11', 'aux', 1443);
    expect(script.indexOf('ufw allow "${SSH_PORT}/tcp"')).toBeLessThan(script.indexOf('ufw --force enable'));
    expect(script).toContain('ufw allow from "198.51.100.11" to any port "1443" proto tcp');
    expect(script).toContain('ufw status numbered | grep -E');
    expect(script.indexOf('ufw --force enable')).toBeLessThan(
      script.indexOf('ufw status numbered | grep -E'),
    );
    expect(script).toContain('ufw --force delete \"$rule_number\"');
    expect(script).toContain('PasswordAuthentication yes');
    expect(script).toContain('SSH_CONFIG_COMMITTED=1');
  });

  it('creates a persistent 1-GiB swap file idempotently without replacing existing swap', () => {
    const script = buildEnsureSwapScript();
    expect(script).toContain("SWAP_PATH='/swapfile-cascade'");
    expect(script).toContain('SWAP_TOTAL_KB < 524288');
    expect(script).toContain('fallocate -l 1G');
    expect(script).toContain('mkswap');
    expect(script).toContain('swapon');
    expect(script).toContain('/etc/fstab');
    expect(script).toContain('vm.swappiness=10');
    expect(script).toContain('ROOT_FREE_KB < 1258292');
  });

  it('includes automatic SWAP provisioning in the confirmed hardening script', () => {
    const script = buildHardeningScript('198.51.100.11', 'aux', 1443);
    expect(script).toContain("SWAP_PATH='/swapfile-cascade'");
    expect(script.indexOf('SWAP_PATH=')).toBeLessThan(script.indexOf('ufw --force enable'));
  });
});

describe('AUX UFW verification builder', () => {
  it('parses the verbose UFW output, where ALLOW rules include the IN direction token', () => {
    const script = buildAuxFirewallVerificationScript('45.90.34.51', 443);
    expect(script).toContain('status="$(ufw status verbose)"');
    expect(script).toContain('<<< "$status"');
    expect(script).toContain("grep -F 'ALLOW IN'");
    expect(script).toContain("grep -vF '45.90.34.51'");
    expect(script).toContain('AUX_FIREWALL_OK');
    expect(script).not.toContain('ufw status | awk');
  });

  it('rejects an invalid port and an empty MAIN address before building a shell script', () => {
    expect(() => buildAuxFirewallVerificationScript('45.90.34.51', 0)).toThrow(/Порт AUX/);
    expect(() => buildAuxFirewallVerificationScript('', 443)).toThrow(/IP-адрес MAIN/);
  });

  it('verifies the exact set of active parallel MAIN addresses on AUX', () => {
    const script = buildAuxFirewallVerificationScript(['198.51.100.10', '198.51.100.11'], 443);
    expect(script).toContain("allowed_ips=('198.51.100.10' '198.51.100.11')");
    expect(script).toContain('allowed_count');
    expect(script).toContain('is not allowed for every active MAIN IP');
    expect(script).toContain('unexpected source');
    expect(script).toContain('AUX_FIREWALL_OK');
    expect(() => buildAuxFirewallVerificationScript(['198.51.100.10', 'bad; rm'], 443)).toThrow(/IP-адрес MAIN/);
  });

  it('synchronizes AUX UFW for multiple MAINs, adding active IPs and deleting stale rules', () => {
    const script = buildAuxFirewallSyncScript(['198.51.100.10', '198.51.100.11'], 443);
    expect(script).toContain("allowed_ips=('198.51.100.10' '198.51.100.11')");
    expect(script).toContain('ufw allow from "$ip" to any port \'443\' proto tcp');
    expect(script).toContain('ufw --force delete "$num"');
    expect(script).toContain('AUX_FIREWALL_SYNCED=1');
    expect(() => buildAuxFirewallSyncScript([], 443)).toThrow(/IP-адрес MAIN/);
    expect(() => buildAuxFirewallSyncScript(['198.51.100.10'], 0)).toThrow(/Порт AUX/);
  });
});

describe('MAIN Stage 3 firewall and E2E builders', () => {
  it('opens only the TCP client port after confirming UFW defaults and an active listener', () => {
    const script = buildMainClientFirewallApplyScript(443);
    expect(script).toContain('ufw status verbose');
    expect(script).toContain('Default: deny \\(incoming\\)');
    expect(script).toContain("ufw allow 443/tcp comment 'Cascade VPN Manager client inbound'");
    expect(script).toContain('ss -H -ltn "sport = :443"');
    expect(script).toContain('CASCADE_MAIN_CLIENT_FIREWALL_OK=1');
    expect(script).toContain('Unexpected UDP exposure');
    expect(script).toContain('client port already has a UFW rule; refusing to alter a pre-existing rule');
    expect(script).not.toContain('ufw allow 443/udp');
  });

  it('verifies the public TCP listener and removes only its own marked rule on rollback', () => {
    const verify = buildMainClientFirewallVerificationScript(443);
    expect(verify).toContain('443/tcp[[:space:]]+ALLOW IN[[:space:]]+Anywhere');
    expect(verify).toContain('MAIN client UDP port must remain closed');
    const rollback = buildMainClientFirewallRollbackScript(443);
    expect(rollback).toContain("comment='Cascade VPN Manager client inbound'");
    expect(rollback).toContain('ufw status numbered');
    expect(rollback).toContain('RSTART+1');
    expect(rollback).toContain('CASCADE_MAIN_CLIENT_FIREWALL_ROLLED_BACK=1');
  });

  it('builds a temporary loopback-only Xray client test without exposing a client service', () => {
    const script = buildMainCascadeE2eScript({
      clientPort: 443,
      clientUuid: '11111111-1111-4111-8111-111111111111',
      clientPublicKey: 'abcdefghijklmnop1234567890abcd',
      clientShortId: 'a1b2c3d4',
      clientSni: 'as-snab.ru',
    });
    expect(script).toContain('listen\": \"127.0.0.1\"');
    expect(script).toContain('\"network\": \"tcp\"');
    expect(script).toContain('/usr/local/x-ui/bin/xray-linux-amd64');
    expect(script).toContain('/usr/local/x-ui/bin/xray-linux-arm64');
    expect(script).toContain('case "$(uname -m)" in');
    expect(script).toContain('--socks5-hostname');
    expect(script).toContain('https://api.ipify.org');
    expect(script).toContain('CASCADE_E2E_CLIENT_IP=');
    expect(script).toContain('trap cleanup EXIT');
    expect(script).toContain('rm -rf -- "$workdir"');
    expect(() =>
      buildMainCascadeE2eScript({
        clientPort: 0,
        clientUuid: '11111111-1111-4111-8111-111111111111',
        clientPublicKey: 'abcdefghijklmnop1234567890abcd',
        clientShortId: 'a1b2c3d4',
        clientSni: 'as-snab.ru',
      }),
    ).toThrow(/порт MAIN/);
  });

  it('builds a temporary Reality client on MAIN for a direct data-path check to the new AUX', () => {
    const base = {
      auxHost: '203.0.113.21',
      auxPort: 8443,
      auxUuid: '22222222-2222-4222-8222-222222222222',
      auxPublicKey: 'abcdefghijklmnop1234567890abcd',
      auxShortId: 'a1b2c3d4',
      auxSni: 'www.microsoft.com',
    };
    const script = buildAuxDirectE2eScript(base);
    expect(script).toContain('"address": "203.0.113.21"');
    expect(script).toContain('"port": 8443');
    expect(script).toContain('"flow": "xtls-rprx-vision"');
    expect(script).toContain('"network": "raw"');
    expect(script).toContain('"serverName": "www.microsoft.com"');
    expect(script).toContain('"password": "abcdefghijklmnop1234567890abcd"');
    expect(script).toContain('"shortId": "a1b2c3d4"');
    expect(script).toContain('--socks5-hostname');
    expect(script).toContain('https://api.ipify.org');
    expect(script).toContain('CASCADE_AUX_E2E_CLIENT_IP=');
    expect(script).toContain('CASCADE_AUX_E2E_OK=1');
    expect(script).toContain('trap cleanup EXIT');
    expect(script).toContain('rm -rf -- "$workdir"');
    expect(script).toContain('/usr/local/x-ui/bin/xray-linux-amd64');
    expect(script).toContain('/usr/local/x-ui/bin/xray-linux-arm64');
    expect(() => buildAuxDirectE2eScript({ ...base, auxPort: 0 })).toThrow(/порт AUX/);
    expect(() => buildAuxDirectE2eScript({ ...base, auxUuid: 'bad' })).toThrow(/UUID AUX/);
    expect(() => buildAuxDirectE2eScript({ ...base, auxSni: 'bad sni' })).toThrow(/SNI/);
    expect(() => buildAuxDirectE2eScript({ ...base, auxHost: 'bad host; rm -rf /' })).toThrow(/адрес AUX/);
  });

  it('expands only small IPv4 ranges for the local SNI scanner', () => {
    expect(expandIpv4Range('45.90.34.51').hosts).toEqual(['45.90.34.51']);
    expect(expandIpv4Range('45.90.34.0/24').hosts).toHaveLength(256);
    expect(expandIpv4Range('45.90.34.0/24').hosts[0]).toBe('45.90.34.0');
    expect(() => expandIpv4Range('45.90.32.0/22')).toThrow(/от \/24/);
    expect(() => expandIpv4Range('999.1.1.1')).toThrow(/IPv4/);
  });

  it('keeps timeweb.com as the last fallback and preserves the client SNI in a custom pool', () => {
    expect(
      resolveCoverTargetCandidates({
        clientSni: 'vpn.example.com',
        coverTargetCandidates: ['edge.example.com', 'timeweb.com', 'backup.example.com'],
      }),
    ).toEqual(['edge.example.com', 'backup.example.com', 'vpn.example.com', 'timeweb.com']);
    const builtIn = resolveCoverTargetCandidates({ clientSni: 'vpn.example.com' });
    expect(builtIn).toEqual(expect.arrayContaining(['timeweb.com', 'yandex.ru', 'wildberries.ru', '2gis.ru']));
    expect(builtIn[builtIn.length - 1]).toBe('timeweb.com');
    expect(builtIn).not.toContain('mail.ru');
  });

  it('builds AUX firewall steps for MAIN replacement without exposing extra sources', () => {
    const allow = buildAuxAllowNewMainScript('198.51.100.77', 443);
    expect(allow).toContain("ufw allow from '198.51.100.77' to any port '443' proto tcp");
    expect(allow).toContain('AUX_FIREWALL_ALLOWED=1');
    const clean = buildAuxRemoveStaleMainScript('198.51.100.77', 443);
    expect(clean).toContain("grep -vF '198.51.100.77'");
    expect(clean).toContain('AUX_FIREWALL_CLEANED=1');
    expect(() => buildAuxAllowNewMainScript('not-an-ip; rm -rf /', 443)).toThrow(/IP-адрес/);
  });

  it('builds a server-side cover-target agent with candidates and rollback', () => {
    const config = buildCoverAutoConfig({
      panelPort: 22670,
      basePath: 'panelpath',
      username: 'admin',
      password: 'secret',
      clientPort: 443,
      clientUuid: '11111111-1111-4111-8111-111111111111',
      clientPublicKey: 'abcdefghijklmnop1234567890abcd',
      clientShortId: 'a1b2c3d4',
      clientSni: 'timeweb.com',
      originalTarget: 'timeweb.com',
      currentTarget: 'www.microsoft.com',
      auxHost: '138.249.0.38',
      auxPort: 443,
      auxSshPort: 2222,
      auxSshUser: 'root',
      originalAuxSni: 'timeweb.com',
      currentAuxSni: 'polsvetsnab.ru',
      candidates: ['yandex.ru', 'www.microsoft.com', 'timeweb.com'],
      intervalSec: 60,
    });
    expect(JSON.parse(config).candidates).toContain('www.microsoft.com');
    expect(JSON.parse(config).agentVersion).toBe(14);
    expect(JSON.parse(config)).toMatchObject({
      auxHost: '138.249.0.38',
      auxPort: 443,
      auxSshPort: 2222,
      auxSshUser: 'root',
      originalAuxSni: 'timeweb.com',
      currentAuxSni: 'polsvetsnab.ru',
    });
    const agent = buildCoverAutoAgentScript();
    expect(agent).toContain('Cascade cover-target watchdog');
    expect(agent).toContain('log_event("rollback"');
    expect(agent).toContain('lastFailureAt');
    expect(agent).toContain('serverNames');
    expect(agent).toContain('load_candidates');
    expect(agent).toContain('pool.json');
    expect(agent).toContain('set_target(CFG, candidate)');
    expect(agent).toContain('int(time.time() * 1000)');
    expect(agent).toContain('set target failed');
    expect(agent).toContain('record_vpn_state(healthy, state)');
    expect(agent).toContain('log_event("vpn_down"');
    expect(agent).toContain('recovered = status == "down"');
    expect(agent).toContain('if recovered:');
    expect(agent).toContain('def order_candidates(values):');
    expect(agent).toContain('cleaned = [domain for domain in cleaned if domain != "timeweb.com"] + ["timeweb.com"]');
    expect(agent).toContain('cleaned = order_candidates(values)');
    expect(agent).toContain('return order_candidates(CFG.get("candidates") or [])');
    expect(agent).toContain('def save_state(update):');
    expect(agent).toContain('json.dump(current, fh, ensure_ascii=False)');
    expect(agent).not.toContain('json.dump(state, fh, ensure_ascii=False)');
    expect(agent).toContain('for scheme in ("http", "https")');
    expect(agent).toContain('panel login failed');
    expect(agent).toContain('obj.get("obj"');
    expect(agent).toContain('shareAddrStrategy');
    expect(agent).toContain('login rejected:');
    expect(agent).toContain('def e2e_check(expected_ip=None):');
    expect(agent).toContain('CASCADE_E2E_EXIT=');
    expect(agent).toContain('script timed out after');
    expect(agent).toContain('check AUX link SNI/target');
    expect(agent).toContain('retry=False');
    expect(agent).toContain('urllib.error.HTTPError');
    expect(agent).toContain('aux_get_sni');
    expect(agent).toContain('apply_aux_pair');
    expect(agent).toContain('restore_aux_pair');
    expect(agent).toContain('currentAuxSni');
    expect(agent).toContain('StrictHostKeyChecking=yes');
    expect(agent).toContain('def log_event(action, old, new, ok, reason, scope="main"):');
    expect(agent).toContain('log_event("switch", aux_actual, candidate, None, reason, "aux")');
    expect(agent).toContain('"result", aux_actual, candidate, True, "E2E restored after AUX SNI switch", "aux"');
    expect(agent).toContain('log_event("vpn_up", "", "", True, detail, "vpn")');
    expect(agent).toContain('def active_aux(cfg=None, state=None):');
    expect(agent).toContain('def aux_egress_ip(aux=None):');
    expect(agent).toContain('def aux_health(aux=None):');
    expect(agent).toContain('def verify_active_aux_data_path(aux, sni, state):');
    expect(agent).toContain('CASCADE_AUX_HEALTH_OK=1');
    expect(agent).toContain('SNI changes skipped');
    expect(agent).toContain('replacement required');
    expect(agent).toContain('def failover_aux(old_aux, current, original, last_detail, state):');
    expect(agent).toContain('e2e_aux.sh');
    expect(agent).toContain('/panel/api/server/getConfigJson');
    expect(agent).toContain('def replace_aux_outbound(template, host, port, sni):');
    expect(agent).toContain('CASCADE_AUX_E2E_OK=1');
    expect(agent).toContain('autoFailoverAux');
    expect(agent).toContain('aux_known_hosts');
    expect(agent).toContain('CASCADE_AUX_EGRESS_IP=');
    const statusScript = buildCoverAutoStatusScript();
    expect(statusScript).toContain(`echo CASCADE_AGENT_STATE_BEGIN
cat /root/.cascade-manager/cover-auto/state.json 2>/dev/null || echo '{}'
echo
echo CASCADE_AGENT_STATE_END`);
    expect(statusScript).toContain('echo CASCADE_AGENT_EVENTS_BEGIN');
    expect(statusScript).toContain('echo CASCADE_AGENT_EVENTS_END');
    const pool = buildCoverPoolBody(['timeweb.com', 'yandex.ru']);
    expect(JSON.parse(pool).candidates).toEqual(['timeweb.com', 'yandex.ru']);
    const poolScript = buildCoverPoolSyncScript(['timeweb.com', 'yandex.ru']);
    expect(poolScript).toContain('CASCADE_COVER_POOL_SAVED=1');
    expect(poolScript).toContain('chmod 0600');
    const probes = buildCoverAutoProbeScripts(['yandex.ru', '2gis.ru']);
    expect(Object.keys(probes)).toEqual(['probe_0.sh', 'probe_1.sh']);
    const install = buildCoverAutoInstallScript({ 'config.json': config, 'agent.py': agent, ...probes });
    expect(install).toContain(COVER_AUTO_DIR);
    expect(install).toContain('systemctl enable cascade-cover-auto.service');
    expect(install).toContain('systemctl restart cascade-cover-auto.service');
    expect(install).toContain('CASCADE_COVER_AUTO_INSTALLED=1');
    const eventScript = buildCoverAutoEventScript({
      ts: 1,
      action: 'switch',
      from: 'timeweb.com',
      to: 'yandex.ru',
      ok: true,
      reason: "it's a manual test",
      scope: 'main',
    });
    expect(eventScript).toContain('events.jsonl');
    expect(eventScript).toContain('timeweb.com');
    expect(eventScript).toContain('"scope":"main"');
    expect(eventScript).toContain("it'\\''s a manual test");
    expect(inferCoverAutoEventScope('switch', 'AUX SNI polsvetsnab.ru unreachable from AUX; switching AUX and MAIN outbound')).toBe('aux');
    expect(inferCoverAutoEventScope('result', 'E2E restored after AUX SNI switch')).toBe('aux');
    expect(inferCoverAutoEventScope('switch', 'E2E failed and current target unreachable')).toBe('main');
    expect(inferCoverAutoEventScope('result', 'E2E still failing after switch (check AUX link SNI/target): timeout')).toBe('main');
    expect(inferCoverAutoEventScope('vpn_up', 'E2E прошёл')).toBe('vpn');
  });

  it('builds AUX SNI helper, dedicated key, forced-command authorization and cleanup', () => {
    const keyScript = buildCoverAutoAuxKeyScript();
    expect(keyScript).toContain("ssh-keygen -q -t ed25519 -N ''");
    expect(keyScript).toContain('CASCADE_AUX_PUBLIC_KEY=');

    const helper = buildCoverAutoAuxHelperScript(443);
    expect(helper).toContain('SSH_ORIGINAL_COMMAND');
    expect(helper).toContain('CASCADE_AUX_SNI=');
    expect(helper).toContain('SNI_PROBE_SUCCESS_COUNT=');
    expect(helper).toContain('CASCADE_AUX_SNI_SET=');
    expect(helper).toContain('CASCADE_AUX_ERROR=');
    expect(helper).toContain('import ipaddress');
    expect(helper).toContain('action == "health"');
    expect(helper).toContain('CASCADE_AUX_HEALTH_OK=1');
    expect(helper).toContain('CASCADE_AUX_SERVICE=');
    expect(helper).toContain('CASCADE_AUX_LISTENER=');
    expect(helper).toContain('action == "egress-ip"');
    expect(helper).toContain('https://api.ipify.org');
    expect(helper).toContain('"curl", "-4"');
    expect(helper).toContain('CASCADE_AUX_EGRESS_IP=');
    expect(helper).toContain('"run", "-test", "-format=json"');
    expect(helper).toContain('"systemctl", "restart", "xray"');
    expect(helper).toContain('-H", "-ltn"');
    expect(helper).toContain('/var/backups/cascade');
    expect(() => buildCoverAutoAuxHelperScript(0)).toThrow(/порт AUX/);

    const probe = buildCoverAutoAuxAccessProbeScript({
      host: '203.0.113.21',
      sshPort: 22,
      sshUser: 'root',
      knownHostsLine: '203.0.113.21 ssh-ed25519 AAAA',
    });
    expect(probe).toContain('StrictHostKeyChecking=yes');
    expect(probe).toContain('ssh -n -F /dev/null');
    expect(probe).toContain('</dev/null');
    expect(probe).toContain('CASCADE_AUX_ACCESS_ERROR=get-sni failed');
    expect(probe).toContain('CASCADE_AUX_ACCESS_ERROR=egress-ip failed');
    expect(probe).toContain('get-sni');
    expect(probe).toContain('egress-ip');
    expect(probe).toContain('CASCADE_AUX_ACCESS_OK=1');

    const dynamicE2e = buildAuxDirectE2eArgsScript({
      auxUuid: '22222222-2222-4222-8222-222222222222',
      auxPublicKey: 'abcdefghijklmnop1234567890abcd',
      auxShortId: 'a1b2c3d4',
    });
    expect(dynamicE2e).toContain('host="${1:-}"');
    expect(dynamicE2e).toContain('22222222-2222-4222-8222-222222222222');
    expect(dynamicE2e).toContain('abcdefghijklmnop1234567890abcd');
    expect(dynamicE2e).toContain('a1b2c3d4');
    expect(dynamicE2e).toContain('CASCADE_AUX_E2E_CLIENT_IP=');
    expect(dynamicE2e).toContain('CASCADE_AUX_E2E_OK=1');
    expect(dynamicE2e).not.toContain('auxHost');
    expect(buildCoverAutoAuxE2eScript({
      auxUuid: '22222222-2222-4222-8222-222222222222',
      auxPublicKey: 'abcdefghijklmnop1234567890abcd',
      auxShortId: 'a1b2c3d4',
    })).toBe(dynamicE2e);

    const cascadeId = '60bea4ea-bcf0-4770-9997-a2e0db25679d';
    const setup = buildCoverAutoAuxSetupScript({
      cascadeId,
      publicKey: `ssh-ed25519 ${'A'.repeat(68)}`,
      helperScript: helper,
    });
    expect(setup).toContain(Buffer.from(helper, 'utf8').toString('base64'));
    const encodedAuth = setup.match(/base64\.b64decode\("([^"]+)"\)/)?.[1] ?? '';
    const authLine = Buffer.from(encodedAuth, 'base64').toString('utf8');
    expect(authLine).toContain('command="/usr/bin/python3 /root/.cascade-manager/cover-auto/aux-control.py"');
    expect(authLine).toContain('no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty');
    expect(authLine).toContain(`cascade-cover-auto-${cascadeId}`);
    expect(setup).toContain(`/root/.ssh/authorized_keys`);
    expect(setup).toContain('CASCADE_AUX_AGENT_SETUP=1');
    expect(setup).toContain('marker not in item.split()');
    const parallelSetup = buildCoverAutoAuxSetupScript({
      cascadeId,
      agentId: `${cascadeId}-parallel`,
      publicKey: `ssh-ed25519 ${'B'.repeat(68)}`,
      helperScript: helper,
    });
    expect(parallelSetup).toContain(`cascade-cover-auto-${cascadeId}-parallel`);
    expect(helper).toContain('get-shared-target');
    expect(helper).toContain('set-shared-target');
    expect(helper).toContain('shared-cover-target');
    const generatedAgent = buildCoverAutoAgentScript();
    expect(generatedAgent).toContain('aux_get_shared_target');
    expect(generatedAgent).toContain('aux_set_shared_target');
    expect(generatedAgent).toContain('shared cover target sync');
    expect(generatedAgent).toContain('Continue with the next pool candidate');
    expect(generatedAgent).toContain('is unreachable too; keeping last reachable target');
    expect(generatedAgent).not.toContain('            current = candidate\n            break');
    expect(() => buildCoverAutoAuxSetupScript({ cascadeId: 'bad id; rm -rf /', publicKey: `ssh-ed25519 ${'A'.repeat(68)}`, helperScript: helper })).toThrow(/ID каскада/);
    expect(() => buildCoverAutoAuxSetupScript({ cascadeId, publicKey: 'not-a-key', helperScript: helper })).toThrow(/публичный ключ/);

    const cleanup = buildCoverAutoAuxCleanupScript(cascadeId);
    expect(cleanup).toContain('CASCADE_AUX_AGENT_CLEANED=1');
    expect(cleanup).toContain(`cascade-cover-auto-${cascadeId}`);
    expect(cleanup).toContain('rm -f /root/.cascade-manager/cover-auto/aux-control.py');
    expect(cleanup).toContain('other_agents');
    expect(cleanup).toContain('marker not in line.split()');
    const parallelCleanup = buildCoverAutoAuxCleanupScript(cascadeId, `${cascadeId}-parallel`);
    expect(parallelCleanup).toContain(`cascade-cover-auto-${cascadeId}-parallel`);
  });

  it('changes only the Reality cover target while keeping the client SNI and keys', () => {
    const uuid = '11111111-1111-4111-8111-111111111111';
    const inbound = buildClientInbound({
      port: 443,
      uuid,
      privateKey: 'private-key',
      shortId: 'a1b2c3d4',
      sni: 'timeweb.com',
    }) as Record<string, unknown>;
    const updated = replaceManagedClientInboundTarget(inbound, 'www.microsoft.com');
    const updatedStream = updated.streamSettings as { realitySettings: Record<string, unknown> };
    const originalStream = inbound.streamSettings as { realitySettings: Record<string, unknown> };
    expect(updatedStream.realitySettings.target).toBe('www.microsoft.com:443');
    expect(updatedStream.realitySettings.serverNames).toEqual(['timeweb.com']);
    expect(updatedStream.realitySettings.privateKey).toBe('private-key');
    expect(originalStream.realitySettings.target).toBe('timeweb.com:443');
    expect(() =>
      assertManagedInboundCompatible(updated, {
        port: 443,
        uuid,
        privateKey: 'private-key',
        shortId: 'a1b2c3d4',
        sni: 'timeweb.com',
        targetHost: 'www.microsoft.com',
      }),
    ).not.toThrow();
    expect(() =>
      assertManagedInboundCompatible(updated, {
        port: 443,
        uuid,
        privateKey: 'private-key',
        shortId: 'a1b2c3d4',
        sni: 'timeweb.com',
      }),
    ).toThrow();
    const built = buildClientInbound({
      port: 443,
      uuid,
      privateKey: 'private-key',
      publicKey: 'public-key',
      shortId: 'a1b2c3d4',
      sni: 'timeweb.com',
      targetHost: 'www.microsoft.com',
      publicHost: 'vpn.example.com',
    }) as {
      streamSettings: { realitySettings: Record<string, unknown> };
      shareAddrStrategy: string;
      shareAddr: string;
    };
    expect(built.streamSettings.realitySettings.target).toBe('www.microsoft.com:443');
    expect(built.streamSettings.realitySettings.serverNames).toEqual(['timeweb.com']);
    expect(built.streamSettings.realitySettings.settings).toMatchObject({
      publicKey: 'public-key',
      fingerprint: 'firefox',
      spiderX: '/',
    });
    expect(built.shareAddrStrategy).toBe('custom');
    expect(built.shareAddr).toBe('vpn.example.com');
  });

  it('builds a no-flow variant for detecting a disabled Vision flow on MAIN', () => {
    const base = {
      clientPort: 443,
      clientUuid: '11111111-1111-4111-8111-111111111111',
      clientPublicKey: 'abcdefghijklmnop1234567890abcd',
      clientShortId: 'a1b2c3d4',
      clientSni: 'as-snab.ru',
    };
    const withFlow = buildMainCascadeE2eScript(base);
    const withoutFlow = buildMainCascadeE2eScript({ ...base, flow: '' });
    expect(withFlow).toContain('"flow": "xtls-rprx-vision"');
    expect(withoutFlow).not.toContain('"flow": "xtls-rprx-vision"');
    expect(() => buildMainCascadeE2eScript({ ...base, flow: 'xtls-rprx-vision' })).not.toThrow();
  });

  it('refuses to reuse a user outbound tag when its protocol is unsafe for the selected route', () => {
    const aux = {
      tag: 'aux',
      protocol: 'vless',
      settings: { address: '138.249.0.38', port: 443, id: 'aux-uuid' },
      streamSettings: {
        network: 'raw',
        security: 'reality',
        realitySettings: { serverName: 'timeweb.cloud', password: 'aux-public', shortId: '11223344' },
      },
    };
    expect(() =>
      mergeMainTemplate(
        { outbounds: [{ tag: 'direct', protocol: 'blackhole' }] },
        aux,
        DEFAULT_CASCADE_SETTINGS,
      ),
    ).toThrow(/DIRECT outbound/);
    expect(() =>
      mergeMainTemplate(
        { outbounds: [{ tag: 'blocked', protocol: 'freedom' }] },
        aux,
        DEFAULT_CASCADE_SETTINGS,
      ),
    ).toThrow(/blackhole outbound/);
  });

  it('merges fail-closed routing and DNS while preserving unrelated template data', () => {
    const current = {
      log: { loglevel: 'warning' },
      outbounds: [
        { tag: 'direct', protocol: 'freedom' },
        { tag: 'blocked', protocol: 'blackhole' },
      ],
      routing: { rules: [{ type: 'field', inboundTag: ['api'], outboundTag: 'api' }] },
      dns: { servers: ['9.9.9.9'] },
    };
    const settings = {
      ...DEFAULT_CASCADE_SETTINGS,
      dnsRouting: true,
      useGeoTags: true,
      blockBittorrent: true,
      forceAuxDomains: ['special.ru'],
      forceDirectDomains: ['vk.com'],
    };
    const merged = mergeMainTemplate(
      current,
      {
        tag: 'aux',
        protocol: 'vless',
        settings: {
          address: '138.249.0.38',
          port: 443,
          id: 'aux-uuid',
          encryption: 'none',
          flow: 'xtls-rprx-vision',
        },
        streamSettings: {
          network: 'raw',
          security: 'reality',
          realitySettings: { serverName: 'timeweb.cloud', password: 'aux-public', shortId: '11223344' },
          sockopt: { domainStrategy: 'UseIPv4' },
        },
      },
      settings,
    );
    const rules = (merged.routing as Record<string, any>).rules as Array<Record<string, any>>;
    expect(
      rules.findIndex((r) => r.outboundTag === 'aux' && r.domain?.includes('domain:special.ru')),
    ).toBeLessThan(rules.findIndex((r) => r.domain?.includes('domain:ru')));
    expect(rules.at(-1)).toMatchObject({ network: 'tcp,udp', outboundTag: 'aux' });
    expect(merged.dns).toMatchObject({ queryStrategy: 'UseIPv4' });
    expect((merged.dns as Record<string, any>).servers).toContain('1.1.1.1');
    expect((merged.dns as Record<string, any>).servers).toContain('8.8.8.8');
    expect((merged.dns as Record<string, any>).servers[0]).toMatchObject({ address: '77.88.8.8' });
    expect(merged.log).toEqual(current.log);
  });
});

describe('VPS resource assessment', () => {
  it('accepts 961 MiB visible RAM as a nominal 1-GiB VPS and checks the raw disk size', () => {
    const result = assessVpsResources({
      cpuCount: 1,
      memoryMiB: 961,
      diskDeviceGb: 10,
      rootFilesystemGiB: 8.6,
    });
    expect(result).toEqual({
      ok: true,
      warning: false,
      memoryOk: true,
      diskOk: true,
      lowMemoryAuxAccepted: false,
    });
  });

  it('uses root filesystem as a warning-level proxy when the hypervisor hides the disk device', () => {
    const result = assessVpsResources({
      cpuCount: 1,
      memoryMiB: 961,
      diskDeviceGb: 0,
      rootFilesystemGiB: 8.6,
    });
    expect(result).toEqual({
      ok: true,
      warning: true,
      memoryOk: true,
      diskOk: true,
      lowMemoryAuxAccepted: false,
    });
  });

  it('does not let SWAP replace a physical RAM or disk requirement', () => {
    const lowRam = assessVpsResources({
      cpuCount: 1,
      memoryMiB: 850,
      diskDeviceGb: 10,
      rootFilesystemGiB: 8.6,
    });
    const smallDisk = assessVpsResources({
      cpuCount: 1,
      memoryMiB: 961,
      diskDeviceGb: 8,
      rootFilesystemGiB: 7.5,
    });
    expect(lowRam.ok).toBe(false);
    expect(smallDisk.ok).toBe(false);
  });
});

describe('assembled MAIN config (current Xray users schema)', () => {
  it('accepts a runtime config that exposes VLESS clients as users', () => {
    const config = {
      inbounds: [
        {
          port: 443,
          protocol: 'vless',
          settings: { users: [{ id: 'client-uuid', flow: 'xtls-rprx-vision' }], decryption: 'none' },
          streamSettings: {
            network: 'tcp',
            security: 'reality',
            realitySettings: {
              privateKey: 'client-private',
              target: 'www.microsoft.com:443',
              serverNames: ['www.microsoft.com'],
              shortIds: ['a1b2c3d4'],
            },
          },
          sniffing: { enabled: true, destOverride: ['http', 'tls', 'quic'] },
        },
      ],
      outbounds: [
        { tag: 'direct', protocol: 'freedom' },
        { tag: 'blocked', protocol: 'blackhole' },
        {
          tag: 'aux',
          protocol: 'vless',
          settings: {
            address: '203.0.113.20',
            port: 443,
            id: 'aux-uuid',
            flow: 'xtls-rprx-vision',
            encryption: 'none',
          },
          streamSettings: {
            network: 'raw',
            security: 'reality',
            realitySettings: { serverName: 'www.microsoft.com', password: 'aux-public', shortId: '11223344' },
          },
        },
      ],
      routing: {
        domainStrategy: 'IPIfNonMatch',
        rules: [
          { ip: ['geoip:private'], outboundTag: 'blocked' },
          { domain: ['domain:ru', 'domain:su', 'domain:xn--p1ai'], outboundTag: 'direct' },
          { network: 'tcp,udp', outboundTag: 'aux' },
        ],
      },
      dns: {
        queryStrategy: 'UseIPv4',
        servers: [
          { address: '77.88.8.8', domains: ['domain:ru', 'domain:su', 'domain:xn--p1ai'] },
          '1.1.1.1',
          '8.8.8.8',
        ],
      },
    };
    expect(() =>
      verifyAssembledMainConfig(config, {
        clientPort: 443,
        clientUuid: 'client-uuid',
        clientShortId: 'a1b2c3d4',
        clientSni: 'www.microsoft.com',
        auxHost: '203.0.113.20',
        auxPort: 443,
        auxUuid: 'aux-uuid',
        auxPublicKey: 'aux-public',
        auxShortId: '11223344',
        auxSni: 'www.microsoft.com',
        dnsRouting: true,
        settings: { blockBittorrent: false, useGeoTags: false, forceDirectDomains: [], forceAuxDomains: [] },
      }),
    ).not.toThrow();
  });
});

describe('assembled MAIN VLESS schema compatibility', () => {
  it('accepts Xray clients array and the inbound-level default flow', () => {
    const config = {
      inbounds: [
        {
          port: 443,
          protocol: 'vless',
          settings: {
            users: [],
            clients: [{ id: 'client-uuid' }],
            flow: 'xtls-rprx-vision',
            decryption: 'none',
          },
          streamSettings: {
            network: 'tcp',
            security: 'reality',
            realitySettings: {
              privateKey: 'client-private',
              target: 'www.microsoft.com:443',
              serverNames: ['www.microsoft.com'],
              shortIds: ['a1b2c3d4'],
            },
          },
          sniffing: { enabled: true, destOverride: ['http', 'tls', 'quic'] },
        },
      ],
      outbounds: [
        { tag: 'direct', protocol: 'freedom' },
        { tag: 'blocked', protocol: 'blackhole' },
        {
          tag: 'aux',
          protocol: 'vless',
          settings: {
            address: '203.0.113.20',
            port: 443,
            id: 'aux-uuid',
            flow: 'xtls-rprx-vision',
            encryption: 'none',
          },
          streamSettings: {
            network: 'raw',
            security: 'reality',
            realitySettings: { serverName: 'www.microsoft.com', password: 'aux-public', shortId: '11223344' },
          },
        },
      ],
      routing: {
        domainStrategy: 'IPIfNonMatch',
        rules: [
          { ip: ['geoip:private'], outboundTag: 'blocked' },
          { domain: ['domain:ru', 'domain:su', 'domain:xn--p1ai'], outboundTag: 'direct' },
          { network: 'tcp,udp', outboundTag: 'aux' },
        ],
      },
      dns: {
        queryStrategy: 'UseIPv4',
        servers: [
          { address: '77.88.8.8', domains: ['domain:ru', 'domain:su', 'domain:xn--p1ai'] },
          '1.1.1.1',
          '8.8.8.8',
        ],
      },
    };
    expect(() =>
      verifyAssembledMainConfig(config, {
        clientPort: 443,
        clientUuid: 'client-uuid',
        clientShortId: 'a1b2c3d4',
        clientSni: 'www.microsoft.com',
        auxHost: '203.0.113.20',
        auxPort: 443,
        auxUuid: 'aux-uuid',
        auxPublicKey: 'aux-public',
        auxShortId: '11223344',
        auxSni: 'www.microsoft.com',
        dnsRouting: true,
        settings: { blockBittorrent: false, useGeoTags: false, forceDirectDomains: [], forceAuxDomains: [] },
      }),
    ).not.toThrow();
  });

  it('does not fall back to users when an explicit empty clients array takes precedence', () => {
    const config = {
      inbounds: [
        {
          port: 443,
          protocol: 'vless',
          settings: {
            users: [{ id: 'client-uuid', flow: 'xtls-rprx-vision' }],
            clients: [],
            decryption: 'none',
          },
          streamSettings: {
            network: 'tcp',
            security: 'reality',
            realitySettings: {
              privateKey: 'client-private',
              target: 'www.microsoft.com:443',
              serverNames: ['www.microsoft.com'],
              shortIds: ['a1b2c3d4'],
            },
          },
          sniffing: { enabled: true, destOverride: ['http', 'tls', 'quic'] },
        },
      ],
      outbounds: [
        { tag: 'direct', protocol: 'freedom' },
        { tag: 'blocked', protocol: 'blackhole' },
        {
          tag: 'aux',
          protocol: 'vless',
          settings: {
            address: '203.0.113.20',
            port: 443,
            id: 'aux-uuid',
            flow: 'xtls-rprx-vision',
            encryption: 'none',
          },
          streamSettings: {
            network: 'raw',
            security: 'reality',
            realitySettings: { serverName: 'www.microsoft.com', password: 'aux-public', shortId: '11223344' },
          },
        },
      ],
      routing: {
        domainStrategy: 'IPIfNonMatch',
        rules: [
          { ip: ['geoip:private'], outboundTag: 'blocked' },
          { domain: ['domain:ru', 'domain:su', 'domain:xn--p1ai'], outboundTag: 'direct' },
          { network: 'tcp,udp', outboundTag: 'aux' },
        ],
      },
      dns: {
        queryStrategy: 'UseIPv4',
        servers: [
          { address: '77.88.8.8', domains: ['domain:ru', 'domain:su', 'domain:xn--p1ai'] },
          '1.1.1.1',
          '8.8.8.8',
        ],
      },
    };
    expect(() =>
      verifyAssembledMainConfig(config, {
        clientPort: 443,
        clientUuid: 'client-uuid',
        clientShortId: 'a1b2c3d4',
        clientSni: 'www.microsoft.com',
        auxHost: '203.0.113.20',
        auxPort: 443,
        auxUuid: 'aux-uuid',
        auxPublicKey: 'aux-public',
        auxShortId: '11223344',
        auxSni: 'www.microsoft.com',
        dnsRouting: true,
        settings: { blockBittorrent: false, useGeoTags: false, forceDirectDomains: [], forceAuxDomains: [] },
      }),
    ).toThrow(/не содержит сохранённый UUID\/flow/);
  });
});

describe('managed MAIN inbound verification', () => {
  const inbound = {
    remark: 'Cascade VPN Manager',
    port: 443,
    protocol: 'vless',
    settings: JSON.stringify({
      decryption: 'none',
      clients: [{ id: 'client-uuid', flow: 'xtls-rprx-vision' }],
    }),
    streamSettings: JSON.stringify({
      network: 'raw',
      security: 'reality',
      realitySettings: {
        privateKey: 'client-private',
        target: 'www.microsoft.com:443',
        serverNames: ['www.microsoft.com'],
        shortIds: ['a1b2c3d4'],
      },
    }),
    sniffing: JSON.stringify({ enabled: true, destOverride: ['http', 'tls', 'quic'] }),
  };
  it('accepts the same managed inbound when resumed after a partial deployment', () => {
    expect(() =>
      assertManagedInboundCompatible(inbound, {
        port: 443,
        uuid: 'client-uuid',
        privateKey: 'client-private',
        shortId: 'a1b2c3d4',
        sni: 'www.microsoft.com',
      }),
    ).not.toThrow();
  });
  it('refuses to overwrite a managed-remark inbound with another UUID', () => {
    const changed = {
      ...inbound,
      settings: JSON.stringify({
        decryption: 'none',
        clients: [{ id: 'other-uuid', flow: 'xtls-rprx-vision' }],
      }),
    };
    expect(() =>
      assertManagedInboundCompatible(changed, {
        port: 443,
        uuid: 'client-uuid',
        privateKey: 'client-private',
        shortId: 'a1b2c3d4',
        sni: 'www.microsoft.com',
      }),
    ).toThrow(/другой UUID клиента/);
  });
});

describe('Stage 3 DNS baseline', () => {
  it('restores the original DNS object when DNS routing is disabled after a previous activation', () => {
    const current = {
      dns: { servers: ['77.88.8.8', '1.1.1.1'], queryStrategy: 'UseIPv4' },
      routing: { rules: [] },
      log: { loglevel: 'warning' },
    };
    const originalDns = { servers: ['9.9.9.9'], queryStrategy: 'UseIP' };
    const restored = restoreStage3DnsBaseline(current, true, originalDns);
    expect(restored.dns).toEqual(originalDns);
    expect(restored.routing).toEqual(current.routing);
    expect(restored.log).toEqual(current.log);
  });

  it('removes the app-added DNS block when the original template did not have one', () => {
    const restored = restoreStage3DnsBaseline(
      { dns: { servers: ['77.88.8.8'] }, routing: {} },
      false,
      undefined,
    );
    expect(restored).not.toHaveProperty('dns');
    expect(restored.routing).toEqual({});
  });
});

describe('Stage 3 managed client flow baseline', () => {
  it('keeps Vision flow only when the backed-up inbound can hold it', () => {
    expect(
      resolveManagedClientBaselineFlow(
        { streamSettings: { network: 'tcp', security: 'reality' } },
        'xtls-rprx-vision',
      ),
    ).toBe('xtls-rprx-vision');
  });

  it('drops a reported Vision flow for a legacy RAW inbound', () => {
    // 3x-ui strips flow on RAW inbounds, so a client API report cannot be
    // restored there; using it as the rollback target makes rollback fail.
    expect(
      resolveManagedClientBaselineFlow(
        { streamSettings: { network: 'raw', security: 'reality' } },
        'xtls-rprx-vision',
      ),
    ).toBe('');
  });

  it('normalizes an unset or unknown flow to empty', () => {
    expect(
      resolveManagedClientBaselineFlow({ streamSettings: { network: 'tcp', security: 'reality' } }, ''),
    ).toBe('');
    expect(
      resolveManagedClientBaselineFlow({ streamSettings: { network: 'tcp', security: 'reality' } }, 'none'),
    ).toBe('');
  });
});
