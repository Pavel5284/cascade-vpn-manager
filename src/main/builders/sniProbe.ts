import type { SniProbeResult } from '@shared/types';


const HOSTNAME_PATTERN = /^(?=.{3,253}$)(?=.*\.)(?![0-9.]+$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))+$/i;

/** Read-only remote test. It writes only a temporary file under /tmp and removes it before exit. */
export function buildSniProbeScript(rawSni: string): string {
  const sni = rawSni.trim().toLowerCase();
  if (!HOSTNAME_PATTERN.test(sni)) throw new Error('Укажите корректное доменное имя SNI без схемы, порта и пути.');
  const quoted = shellQuote(sni);
  return `#!/usr/bin/env bash
set +e
host=${quoted}
probe_file="$(mktemp /tmp/cascade-sni-probe.XXXXXX 2>/dev/null)" || { echo 'SNI_PROBE_ERROR=Не удалось создать временный файл проверки' ; exit 0; }
success_file="$(mktemp /tmp/cascade-sni-success.XXXXXX 2>/dev/null)" || { rm -f "$probe_file"; echo 'SNI_PROBE_ERROR=Не удалось создать временный файл сертификата' ; exit 0; }
cleanup() { rm -f "$probe_file" "$success_file"; }
trap cleanup EXIT
dns_addresses="$(getent ahosts "$host" 2>/dev/null | awk '{print $1}' | awk '!seen[$0]++' | head -n 6 | paste -sd, -)"
passed_count=0
attempt_count=3
latencies=()
last_exit=1
for attempt in 1 2 3; do
  sample_start="$(date +%s%3N 2>/dev/null || echo 0)"
  timeout 12 openssl s_client -connect "${'${host}'}:443" -servername "$host" -tls1_3 -alpn h2 -verify 5 -verify_return_error -verify_hostname "$host" -showcerts </dev/null >"$probe_file" 2>&1
  last_exit=$?
  sample_end="$(date +%s%3N 2>/dev/null || echo 0)"
  sample_ms=0
  if [[ "$sample_start" =~ ^[0-9]+$ && "$sample_end" =~ ^[0-9]+$ ]] && (( sample_end >= sample_start )); then sample_ms=$((sample_end - sample_start)); fi
  latencies+=("$sample_ms")
  if grep -Fq 'TLSv1.3' "$probe_file" && grep -Fq 'ALPN protocol: h2' "$probe_file" && { grep -Fq 'Verify return code: 0 (ok)' "$probe_file" || grep -Fq 'Verification: OK' "$probe_file"; } && (( last_exit == 0 )); then
    passed_count=$((passed_count + 1))
    cp "$probe_file" "$success_file"
  fi
  sleep 1
done
if (( passed_count > 0 )); then cp "$success_file" "$probe_file"; fi
sorted_latencies=( $(printf '%s\\n' "${'${latencies[@]}'}" | sort -n) )
median_latency=0
if (( ${'${#sorted_latencies[@]}'} > 0 )); then median_latency="${'${sorted_latencies[1]}'}"; fi
tls_version="$(grep -Eo 'TLSv1\\.[0-3]' "$probe_file" | tail -n 1 | tr -d '\\r')"
alpn="$(sed -nE 's/.*ALPN protocol: *//p' "$probe_file" | head -n 1 | tr -d '\\r')"
verification="$(grep -E 'Verify return code:|Verification:' "$probe_file" | tail -n 1 | sed 's/^[[:space:]]*//' | tr -d '\\r')"
cert_info="$(awk '/-----BEGIN CERTIFICATE-----/{capture=1} capture{print} /-----END CERTIFICATE-----/{exit}' "$probe_file" | openssl x509 -noout -subject -issuer -enddate 2>/dev/null)"
cert_subject="$(sed -n 's/^subject=//p' <<< "$cert_info" | head -n 1)"
cert_issuer="$(sed -n 's/^issuer=//p' <<< "$cert_info" | head -n 1)"
cert_not_after="$(sed -n 's/^notAfter=//p' <<< "$cert_info" | head -n 1)"
diagnostics="$(grep -E 'error:|Verify return code:|Verification:|connect:|Connection refused|timed out|no peer certificate|No ALPN negotiated' "$probe_file" | tail -n 4 | tr '\\n' ' ' | cut -c1-400)"
latency_samples="$(printf '%s\\n' "${'${latencies[@]}'}" | paste -sd, -)"
printf 'SNI_PROBE_DNS=%s\\n' "$dns_addresses"
printf 'SNI_PROBE_TLS=%s\\n' "$tls_version"
printf 'SNI_PROBE_ALPN=%s\\n' "$alpn"
printf 'SNI_PROBE_VERIFY=%s\\n' "$verification"
printf 'SNI_PROBE_SUBJECT=%s\\n' "$cert_subject"
printf 'SNI_PROBE_ISSUER=%s\\n' "$cert_issuer"
printf 'SNI_PROBE_NOT_AFTER=%s\\n' "$cert_not_after"
printf 'SNI_PROBE_LATENCY_MS=%s\\n' "$median_latency"
printf 'SNI_PROBE_LATENCY_SAMPLES=%s\\n' "$latency_samples"
printf 'SNI_PROBE_SUCCESS_COUNT=%s\\n' "$passed_count"
printf 'SNI_PROBE_ATTEMPT_COUNT=%s\\n' "$attempt_count"
printf 'SNI_PROBE_EXIT=%s\\n' "$last_exit"
printf 'SNI_PROBE_DIAGNOSTICS=%s\\n' "$diagnostics"
exit 0
`;
}

export function parseSniProbeOutput(input: {
  serverId: string;
  serverLabel: string;
  sni: string;
  output: string;
  checkedAt?: number;
}): SniProbeResult {
  const values = new Map<string, string>();
  for (const line of input.output.split(/\r?\n/)) {
    const match = line.match(/^SNI_PROBE_([A-Z_]+)=(.*)$/);
    if (match) values.set(match[1]!, match[2]!.trim());
  }
  const dnsAddresses = (values.get('DNS') ?? '').split(',').map((value) => value.trim()).filter(Boolean);
  const tlsVersion = values.get('TLS') || null;
  const alpn = values.get('ALPN') || null;
  const verification = values.get('VERIFY') || null;
  const certificateVerified = Boolean(verification && (/Verify return code:\s*0\s*\(ok\)/i.test(verification) || /Verification:\s*OK/i.test(verification)));
  const certificateSubject = values.get('SUBJECT') || null;
  const certificateIssuer = values.get('ISSUER') || null;
  const certificateNotAfter = values.get('NOT_AFTER') || null;
  const rawLatency = Number(values.get('LATENCY_MS'));
  const latencyMs = Number.isFinite(rawLatency) && rawLatency >= 0 ? rawLatency : null;
  const latencySamplesMs = (values.get('LATENCY_SAMPLES') ?? '').split(',').filter((value) => value.trim().length > 0).map(Number).filter((value) => Number.isFinite(value) && value >= 0);
  const successCount = Number(values.get('SUCCESS_COUNT') ?? 0);
  const attemptCount = Number(values.get('ATTEMPT_COUNT') ?? 0);
  const opensslExit = Number(values.get('EXIT') ?? 1);
  const diagnostics = values.get('DIAGNOSTICS') || values.get('ERROR') || null;
  const failures: string[] = [];
  if (!dnsAddresses.length) failures.push('домен не разрешается через DNS');
  if (tlsVersion !== 'TLSv1.3') failures.push('не подтверждён TLS 1.3');
  if (alpn !== 'h2') failures.push('сервер не согласовал ALPN h2');
  if (!certificateVerified || !certificateSubject || !certificateNotAfter) failures.push('не подтверждены цепочка сертификата и соответствие доменного имени');
  if (attemptCount !== 3 || successCount !== 3 || latencySamplesMs.length !== 3 || opensslExit !== 0) failures.push(`стабильность TLS подтверждена только ${successCount}/${attemptCount} раз`);
  const ok = failures.length === 0;
  return {
    serverId: input.serverId,
    serverLabel: input.serverLabel,
    sni: input.sni,
    ok,
    dnsAddresses,
    tlsVersion,
    alpn,
    certificateVerified,
    verification,
    certificateSubject,
    certificateIssuer,
    certificateNotAfter,
    latencyMs,
    latencySamplesMs,
    successCount: Number.isFinite(successCount) ? successCount : 0,
    attemptCount: Number.isFinite(attemptCount) ? attemptCount : 0,
    diagnostics,
    message: ok
      ? `Техническая TLS-проверка пройдена на ${input.serverLabel}: DNS, TLS 1.3, h2 и проверка сертификата подтверждены.`
      : `SNI ${input.sni} не прошёл проверку на ${input.serverLabel}: ${failures.join('; ')}.${diagnostics ? ` ${diagnostics}` : ''}`,
    checkedAt: input.checkedAt ?? Date.now()
  };
}

function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}
