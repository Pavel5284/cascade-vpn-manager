import React, { useEffect, useRef, useState } from 'react';
import {
  Box,
  Button,
  Chip,
  Divider,
  Grid,
  LinearProgress,
  Paper,
  Stack,
  TextField,
  Typography,
} from '@mui/material';
import {
  Activity,
  Check,
  CheckCircle2,
  ChevronDown,
  CircleHelp,
  ListChecks,
  Play,
  Plus,
  QrCode,
  Save,
  Search,
  Shield,
  ShieldCheck,
} from 'lucide-react';
import type {
  AuxDeployState,
  CascadeSettings,
  DeployInfo,
  DeployProgress,
  MainDeployState,
  ServerRecord,
  SniProbeResult,
  SniScanProgress,
  SniTarget,
  Stage3DeployState,
} from '@shared/types';
import {
  COVER_TARGET_CANDIDATES,
  DEFAULT_CASCADE_SETTINGS,
  resolveCoverTargetCandidates,
} from '@shared/types';
import { useAppStore } from '../store/useAppStore';
import {
  ActionButton,
  Field,
  Notice,
  PageHeading,
  SectionCard,
  SelectField,
  StatusChip,
  ToggleRow,
} from '../ui';
import { defaultCidr, errorText, fmtDate } from '../format';

interface RankedCandidate {
  domain: string;
  main?: SniProbeResult;
  aux?: SniProbeResult;
  score: number;
  avgLatency: number;
}

function settingValuesEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (Array.isArray(a) || Array.isArray(b)) {
    return JSON.stringify(a ?? null) === JSON.stringify(b ?? null);
  }
  return false;
}

function cascadeSettingsEqual(a: CascadeSettings, b: CascadeSettings): boolean {
  const keys = new Set([...Object.keys(a), ...Object.keys(b)]) as Set<keyof CascadeSettings>;
  for (const key of keys) {
    if (!settingValuesEqual(a[key], b[key])) return false;
  }
  return true;
}

/**
 * Apply values that changed in the saved cascade without discarding fields the
 * operator has already edited locally (e.g. a typed but unsaved SNI).
 */
function mergeCascadeSettings(
  current: CascadeSettings,
  previousBase: CascadeSettings | null,
  incoming: CascadeSettings,
): CascadeSettings {
  if (!previousBase) return { ...incoming };
  const merged: Record<string, unknown> = { ...incoming };
  const keys = new Set([
    ...Object.keys(incoming),
    ...Object.keys(current),
    ...Object.keys(previousBase),
  ]);
  for (const key of keys) {
    const currentValue = (current as unknown as Record<string, unknown>)[key];
    const baseValue = (previousBase as unknown as Record<string, unknown>)[key];
    if (!settingValuesEqual(currentValue, baseValue)) {
      merged[key] = currentValue;
    }
  }
  return merged as unknown as CascadeSettings;
}

export function WizardPage({
  profileName,
  servers,
  cascade,
  onSave,
  onPreflight,
  onAdd,
  onHarden,
  onDeployAux,
  auxDeployState,
  onDeployMain,
  mainDeployState,
  stage3DeployState,
  onDeployStage3,
  deployInfo,
  deployProgress,
  onProbeSni,
  onApplySni,
  onApplyCoverTarget,
  onRefreshCascade,
  busy,
}: {
  profileName?: string;
  servers: ServerRecord[];
  cascade: ReturnType<typeof useAppStore.getState>['cascade'];
  onSave: (settings: CascadeSettings, main: string, aux: string) => Promise<unknown>;
  onPreflight: (server: ServerRecord) => void;
  onAdd: () => void;
  onHarden: () => void;
  onDeployAux: () => void;
  auxDeployState: AuxDeployState | null;
  onDeployMain: () => void;
  mainDeployState: MainDeployState | null;
  stage3DeployState: Stage3DeployState | null;
  onDeployStage3: () => void;
  deployInfo: DeployInfo | null;
  deployProgress: DeployProgress[];
  onProbeSni: (serverId: string, sni: string) => Promise<SniProbeResult | null>;
  onApplySni: (target: SniTarget, sni: string) => void;
  onApplyCoverTarget: (target: string) => void;
  onRefreshCascade: () => Promise<void>;
  busy: boolean;
}) {
  const [mainId, setMainId] = useState(
    cascade?.mainServerId ?? servers.find((s) => s.role === 'main')?.id ?? '',
  );
  const [auxId, setAuxId] = useState(cascade?.auxServerId ?? servers.find((s) => s.role === 'aux')?.id ?? '');
  const [form, setForm] = useState<CascadeSettings>(cascade?.settings ?? { ...DEFAULT_CASCADE_SETTINGS });
  const syncedSettings = useRef<CascadeSettings | null>(cascade?.settings ?? null);
  const syncedSelection = useRef({
    mainId,
    auxId,
    cascadeMainId: cascade?.mainServerId ?? null,
    cascadeAuxId: cascade?.auxServerId ?? null,
  });
  const selectionEdited = useRef({ main: false, aux: false });
  const [advanced, setAdvanced] = useState(false);
  const [clientProbe, setClientProbe] = useState<SniProbeResult | null>(null);
  const [auxProbe, setAuxProbe] = useState<SniProbeResult | null>(null);
  const [coverProbe, setCoverProbe] = useState<SniProbeResult | null>(null);
  const [candidateResults, setCandidateResults] = useState<SniProbeResult[]>([]);
  const [candidateBusy, setCandidateBusy] = useState(false);
  const [poolBusy, setPoolBusy] = useState(false);
  const [scanCidrMain, setScanCidrMain] = useState(() => {
    const selected = servers.find((server) => server.id === mainId);
    return selected ? defaultCidr(selected.host) : '';
  });
  const [scanCidrAux, setScanCidrAux] = useState(() => {
    const selected = servers.find((server) => server.id === auxId);
    return selected ? defaultCidr(selected.host) : '';
  });
  const [rankBusy, setRankBusy] = useState(false);
  const [scanProgress, setScanProgress] = useState<SniScanProgress | null>(null);
  const [probeProgress, setProbeProgress] = useState<{
    done: number;
    total: number;
    domain: string;
    ok: boolean;
  } | null>(null);
  const [rankResults, setRankResults] = useState<RankedCandidate[]>([]);
  const [autoAddedDomains, setAutoAddedDomains] = useState<string[]>([]);
  const rankCancelled = useRef(false);
  const resolvedCandidates = resolveCoverTargetCandidates(form);
  const resolvedCandidateSet = new Set(resolvedCandidates);

  // Background cover-auto sync updates cascade.settings (including clientCoverTarget
  // and auxSni). Keep the wizard in sync with those server-side changes while
  // preserving fields the operator has edited but not saved yet.
  useEffect(() => {
    if (!cascade) return;
    const previousBase = syncedSettings.current;
    if (previousBase !== cascade.settings) {
      syncedSettings.current = cascade.settings;
      setForm((current) => {
        const merged = mergeCascadeSettings(current, previousBase, cascade.settings);
        return cascadeSettingsEqual(current, merged) ? current : merged;
      });
    }
    const selection = syncedSelection.current;
    if (selection.cascadeMainId !== cascade.mainServerId) {
      if (!selectionEdited.current.main) {
        selection.mainId = cascade.mainServerId;
        setMainId(cascade.mainServerId);
      }
      selection.cascadeMainId = cascade.mainServerId;
    }
    if (selection.cascadeAuxId !== cascade.auxServerId) {
      if (!selectionEdited.current.aux) {
        selection.auxId = cascade.auxServerId;
        setAuxId(cascade.auxServerId);
      }
      selection.cascadeAuxId = cascade.auxServerId;
    }
  }, [cascade]);
  useEffect(() => {
    const main = servers.find((server) => server.id === mainId);
    if (main) setScanCidrMain((previous) => previous || defaultCidr(main.host));
    const aux = servers.find((server) => server.id === auxId);
    if (aux) setScanCidrAux((previous) => previous || defaultCidr(aux.host));
  }, [mainId, auxId, servers]);
  useEffect(() => window.cascade.scan.onProgress(setScanProgress), []);
  useEffect(() => window.cascade.deploy.onProbeProgress(setProbeProgress), []);

  const mainOptions = servers.filter((s) => s.role === 'main');
  const auxOptions = servers.filter((s) => s.role === 'aux');
  const parallelMains = servers.filter((s) => s.role === 'main-parallel');
  const canSave = Boolean(mainId && auxId && mainId !== auxId);
  const savedSettingsMatch = Boolean(cascade && JSON.stringify(form) === JSON.stringify(cascade.settings));
  const savedSelectionMatch = Boolean(
    cascade && cascade.mainServerId === mainId && cascade.auxServerId === auxId,
  );
  const stage3ConfigurationSaved = savedSettingsMatch && savedSelectionMatch;

  function updateCandidates(value: string) {
    const parsed = [
      ...new Set(
        value
          .split(/[\s,;]+/)
          .map((item) => item.trim().toLowerCase())
          .filter(Boolean),
      ),
    ];
    setForm({ ...form, coverTargetCandidates: parsed.length ? parsed : undefined });
    setCandidateResults([]);
  }

  async function checkCandidates() {
    const selected = servers.find((server) => server.id === mainId);
    if (!selected) return;
    setCandidateBusy(true);
    setCandidateResults([]);
    try {
      for (const domain of resolvedCandidates) {
        const result = await onProbeSni(selected.id, domain);
        if (result) setCandidateResults((prev) => [...prev, result]);
      }
    } finally {
      setCandidateBusy(false);
    }
  }

  async function scanAndRank() {
    const main = servers.find((server) => server.id === mainId);
    const aux = servers.find((server) => server.id === auxId);
    if (!main || !aux) return useAppStore.getState().notify('warning', 'Сначала выберите MAIN и AUX.');
    if (!scanCidrMain.trim())
      return useAppStore.getState().notify('warning', 'Укажите сеть MAIN для сканирования.');
    if (
      !window.confirm(
        `Сканировать ${scanCidrMain.trim()}${scanCidrAux.trim() ? ` и ${scanCidrAux.trim()}` : ''}? Будут отправлены TLS-запросы на соседние IP. Запускайте только для сетей своих VPS.`,
      )
    )
      return;
    setRankBusy(true);
    useAppStore.getState().setBusy(true);
    rankCancelled.current = false;
    setRankResults([]);
    setAutoAddedDomains([]);
    setScanProgress(null);
    setProbeProgress(null);
    try {
      const mainScan = await window.cascade.scan.neighbors(scanCidrMain.trim());
      if (rankCancelled.current) return;
      const auxScan = scanCidrAux.trim() ? await window.cascade.scan.neighbors(scanCidrAux.trim()) : [];
      if (rankCancelled.current) return;
      const domains = new Map<string, number>();
      for (const item of [...mainScan, ...auxScan]) {
        const previous = domains.get(item.domain);
        domains.set(
          item.domain,
          previous === undefined ? item.latencyMs : Math.min(previous, item.latencyMs),
        );
      }
      const probeList = [...domains.entries()]
        .sort((a, b) => a[1] - b[1])
        .slice(0, 40)
        .map(([domain]) => domain);
      if (!probeList.length) {
        useAppStore
          .getState()
          .notify('warning', 'Сканирование не нашло доменов с TLS 1.3 и h2. Попробуйте другой диапазон.');
        return;
      }
      setProbeProgress(null);
      const mainProbes = await window.cascade.deploy.probeSniBatch(main.id, probeList);
      if (rankCancelled.current) return;
      const auxProbes = scanCidrAux.trim()
        ? await window.cascade.deploy.probeSniBatch(aux.id, probeList)
        : [];
      if (rankCancelled.current) return;
      const mainMap = new Map(mainProbes.map((item) => [item.sni, item]));
      const auxMap = new Map(auxProbes.map((item) => [item.sni, item]));
      const ranked: RankedCandidate[] = probeList
        .map((domain) => {
          const mainProbe = mainMap.get(domain);
          const auxProbe = auxMap.get(domain);
          const score = (mainProbe?.ok ? 1 : 0) + (auxProbe?.ok ? 1 : 0);
          const latencies = [mainProbe?.latencyMs, auxProbe?.latencyMs].filter(
            (value): value is number => typeof value === 'number',
          );
          return {
            domain,
            main: mainProbe,
            aux: auxProbe,
            score,
            avgLatency: latencies.length
              ? Math.round(latencies.reduce((sum, value) => sum + value, 0) / latencies.length)
              : 999999,
          };
        })
        .sort((a, b) => b.score - a.score || a.avgLatency - b.avgLatency);
      setRankResults(ranked);
      const top = ranked.filter((item) => item.score > 0).slice(0, 20);
      if (top.length) {
        const domains = top.map((item) => item.domain);
        setAutoAddedDomains(domains);
        setCandidateResults([]);
        setForm((current) => ({ ...current, coverTargetCandidates: domains }));
        const saved = await window.cascade.deploy.saveCoverPool(domains).catch(() => false);
        await onRefreshCascade().catch(() => undefined);
        useAppStore
          .getState()
          .notify(
            saved ? 'success' : 'warning',
            saved
              ? `Проверено ${ranked.length} доменов; ${top.length} лучших добавлены в пул и автоматически сохранены в профиле и на MAIN. Выберите домен в карточках ниже.`
              : `Проверено ${ranked.length} доменов; ${top.length} лучших добавлены в пул и сохранены в профиле, но MAIN не подтвердил запись pool.json. Проверьте SSH.`,
          );
      } else {
        useAppStore
          .getState()
          .notify('warning', 'Ни один домен не прошёл проверку с MAIN/AUX. Попробуйте другой диапазон.');
      }
    } catch (error) {
      useAppStore.getState().notify('error', errorText(error));
    } finally {
      setRankBusy(false);
      useAppStore.getState().setBusy(false);
    }
  }

  function cancelRank() {
    rankCancelled.current = true;
    void window.cascade.scan.cancel().catch(() => undefined);
  }
  function addRankedCandidate(domain: string) {
    setForm((current) => {
      const base = current.coverTargetCandidates ?? COVER_TARGET_CANDIDATES;
      return { ...current, coverTargetCandidates: [...new Set([...base, domain])] };
    });
    setCandidateResults([]);
  }
  async function savePoolOnMain() {
    const candidates = form.coverTargetCandidates ?? COVER_TARGET_CANDIDATES;
    setPoolBusy(true);
    useAppStore.getState().setBusy(true);
    try {
      const saved = await window.cascade.deploy.saveCoverPool(candidates);
      await onRefreshCascade().catch(() => undefined);
      useAppStore
        .getState()
        .notify(
          saved ? 'success' : 'warning',
          saved
            ? 'Пул SNI сохранён в профиле и на MAIN; агент будет использовать его.'
            : 'Пул сохранён в профиле, но MAIN не подтвердил запись pool.json. Проверьте SSH.',
        );
    } catch (error) {
      useAppStore.getState().notify('error', errorText(error));
    } finally {
      setPoolBusy(false);
      useAppStore.getState().setBusy(false);
    }
  }

  return (
    <>
      <PageHeading
        eyebrow="Мастер настройки"
        title="Мастер каскада"
        description={`Профиль: ${profileName ?? 'не выбран'}. Основной и параллельные MAIN принимают клиентские подключения, AUX становится общим внешним выходом.`}
        actions={
          <Stack direction="row" spacing={1} useFlexGap sx={{ flexWrap: 'wrap' }}>
            <Chip size="small" color="primary" label="01 · Серверы" />
            <Chip size="small" variant="outlined" label="02 · Параметры" />
            <Chip size="small" variant="outlined" label="03 · Запуск" />
          </Stack>
        }
      />

      <Grid container spacing={2}>
        <Grid size={{ xs: 12, lg: 8 }}>
          <Stack spacing={2}>
            <SectionCard
              title="Главный сервер · MAIN"
              subtitle="Точка подключения клиентов. Здесь будет установлена панель 3x-ui."
            >
              <Stack
                direction={{ xs: 'column', sm: 'row' }}
                spacing={1}
                sx={{ alignItems: { xs: 'stretch', sm: 'center' } }}
              >
                <Box sx={{ flex: 1, minWidth: 0 }}>
                  <SelectField
                    label="MAIN"
                    value={mainId}
                    onChange={(e) => {
                      const value = e.target.value;
                      setMainId(value);
                      syncedSelection.current.mainId = value;
                      selectionEdited.current.main = Boolean(cascade && value !== cascade.mainServerId);
                    }}
                  >
                    <option value="">Выберите MAIN</option>
                    {mainOptions.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.label} — {s.host}
                      </option>
                    ))}
                  </SelectField>
                </Box>
                {mainId && (
                  <ActionButton
                    variant="outlined"
                    action={`preflight-${mainId}`}
                    onClick={() => onPreflight(servers.find((s) => s.id === mainId)!)}
                    startIcon={<ListChecks size={14} />}
                  >
                    Проверить
                  </ActionButton>
                )}
                <Button variant="text" startIcon={<Plus size={14} />} onClick={onAdd}>
                  Добавить
                </Button>
              </Stack>
            </SectionCard>

            <SectionCard
              title="Выходной сервер · AUX"
              subtitle="Отдельный Xray без панели. Порт будет принимать соединения только от MAIN."
            >
              <Stack
                direction={{ xs: 'column', sm: 'row' }}
                spacing={1}
                sx={{ alignItems: { xs: 'stretch', sm: 'center' } }}
              >
                <Box sx={{ flex: 1, minWidth: 0 }}>
                  <SelectField
                    label="AUX"
                    value={auxId}
                    onChange={(e) => {
                      const value = e.target.value;
                      setAuxId(value);
                      syncedSelection.current.auxId = value;
                      selectionEdited.current.aux = Boolean(cascade && value !== cascade.auxServerId);
                    }}
                  >
                    <option value="">Выберите AUX</option>
                    {auxOptions.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.label} — {s.host}
                      </option>
                    ))}
                  </SelectField>
                </Box>
                {auxId && (
                  <ActionButton
                    variant="outlined"
                    action={`preflight-${auxId}`}
                    onClick={() => onPreflight(servers.find((s) => s.id === auxId)!)}
                    startIcon={<ListChecks size={14} />}
                  >
                    Проверить
                  </ActionButton>
                )}
                <Button variant="text" startIcon={<Plus size={14} />} onClick={onAdd}>
                  Добавить
                </Button>
              </Stack>
            </SectionCard>

            {parallelMains.length > 0 && (
              <SectionCard
                title="Параллельные MAIN"
                subtitle="Работают одновременно с основным MAIN через тот же AUX. Порты, SNI, cover target и правила маршрутизации общие для всего каскада."
              >
                <Stack spacing={1}>
                  {parallelMains.map((server) => (
                    <Paper key={server.id} variant="outlined" sx={{ p: 1.5 }}>
                      <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1} sx={{ alignItems: { xs: 'flex-start', sm: 'center' }, justifyContent: 'space-between' }}>
                        <Box>
                          <Typography variant="subtitle2" sx={{ fontWeight: 700 }}>
                            {server.label} — {server.host}
                          </Typography>
                          <Typography variant="caption" color="text.secondary">
                            SSH {server.host}:{server.sshPort} · {server.publicHost ? `домен клиентов ${server.publicHost}` : 'без публичного домена'} · SNI/cover target общие
                          </Typography>
                        </Box>
                        <StatusChip tone={server.parallelConnected ? 'green' : 'yellow'} label={server.parallelConnected ? 'Подключён к AUX' : 'Не подключён'} />
                      </Stack>
                    </Paper>
                  ))}
                </Stack>
                <Typography variant="caption" color="text.secondary" component="div" sx={{ mt: 1.5 }}>
                  Подключение, смена публичного домена и синхронизация клиентов выполняются на странице «Серверы».
                  В мастере настраиваются только общие для всех MAIN параметры.
                </Typography>
              </SectionCard>
            )}

            <SectionCard
              title="Параметры подключения"
              subtitle="Базовые значения из ТЗ. Основные параметры доступны сразу, расширенные — отдельно."
            >
              <Grid container spacing={2}>
                <Grid size={{ xs: 12, sm: 6 }}>
                  <Field
                    label="Порт клиентов на MAIN"
                    type="number"
                    slotProps={{ htmlInput: { min: 1, max: 65535 } }}
                    value={form.clientPort}
                    onChange={(e) => setForm({ ...form, clientPort: Number(e.target.value) })}
                  />
                </Grid>
                <Grid size={{ xs: 12, sm: 6 }}>
                  <Field
                    label="Порт Xray на AUX"
                    type="number"
                    slotProps={{ htmlInput: { min: 1, max: 65535 } }}
                    value={form.auxPort}
                    onChange={(e) => setForm({ ...form, auxPort: Number(e.target.value) })}
                  />
                </Grid>
              </Grid>
              <Button
                variant="text"
                sx={{ mt: 1 }}
                startIcon={
                  <ChevronDown
                    size={15}
                    style={{
                      transform: advanced ? 'rotate(180deg)' : undefined,
                      transition: 'transform .15s',
                    }}
                  />
                }
                onClick={() => setAdvanced(!advanced)}
              >
                Дополнительные параметры
              </Button>
              {advanced && (
                <Stack spacing={2} sx={{ mt: 1 }}>
                  <Field
                    label="Порт панели 3x-ui (случайный)"
                    type="number"
                    slotProps={{ htmlInput: { min: 20000, max: 60000 } }}
                    value={form.panelPort || ''}
                    placeholder="Будет сгенерирован автоматически"
                    onChange={(e) => setForm({ ...form, panelPort: Number(e.target.value) })}
                  />
                  <Paper variant="outlined" sx={{ p: 1.5 }}>
                    <Stack spacing={1}>
                      <ToggleRow
                        title="Блокировать BitTorrent"
                        checked={form.blockBittorrent}
                        onChange={(v) => setForm({ ...form, blockBittorrent: v })}
                      />
                      <ToggleRow
                        title="Использовать geoip:ru"
                        checked={form.useGeoTags}
                        onChange={(v) => setForm({ ...form, useGeoTags: v })}
                      />
                      <ToggleRow
                        title="DNS по маршрутам"
                        checked={form.dnsRouting}
                        onChange={(v) => setForm({ ...form, dnsRouting: v })}
                      />
                      <ToggleRow
                        title="Fallback на MAIN (не реализован)"
                        checked={false}
                        onChange={() => {}}
                        disabled
                        danger
                      />
                    </Stack>
                  </Paper>
                  <Field
                    label="Всегда напрямую (домены, через запятую)"
                    multiline
                    minRows={3}
                    value={form.forceDirectDomains.join(', ')}
                    onChange={(e) =>
                      setForm({
                        ...form,
                        forceDirectDomains: e.target.value
                          .split(',')
                          .map((s) => s.trim())
                          .filter(Boolean),
                      })
                    }
                  />
                  <Field
                    label="Всегда через AUX (домены, через запятую)"
                    multiline
                    minRows={2}
                    value={form.forceAuxDomains.join(', ')}
                    onChange={(e) =>
                      setForm({
                        ...form,
                        forceAuxDomains: e.target.value
                          .split(',')
                          .map((s) => s.trim())
                          .filter(Boolean),
                      })
                    }
                  />
                </Stack>
              )}
            </SectionCard>

            <SectionCard
              title="SNI и проверка маскировочного домена"
              subtitle="Проверка запускается непосредственно с выбранного VPS: три последовательных TLS-пробы, без изменения конфигурации."
            >
              <Notice severity="info" sx={{ mb: 2 }}>
                Результат подтверждает DNS, TLS 1.3, h2 и сертификат с MAIN/AUX. Он не доказывает доступность
                через сеть конкретного оператора или отсутствие блокировки IP.
              </Notice>

              <Paper variant="outlined" sx={{ p: 2, mb: 2 }}>
                <Typography variant="subtitle2" sx={{ fontWeight: 700 }}>
                  Шаг 1 · Подбор SNI по соседству
                </Typography>
                <Typography variant="caption" color="text.secondary" component="div" sx={{ mb: 1.5 }}>
                  Сканирует /24 вокруг MAIN и AUX, проверяет каждый домен с обоих серверов и автоматически
                  добавляет 20 лучших в пул (сохраняя в профиле и на MAIN). Отмечать их вручную не нужно;
                  кнопка «В пул» остаётся только для доменов ниже топ-20. Дальше выберите домены в карточках
                  ниже. Запускается с этого компьютера, не с VPS.
                </Typography>
                <Grid container spacing={1.5}>
                  <Grid size={{ xs: 12, sm: 4 }}>
                    <Field
                      label="Сеть MAIN"
                      value={scanCidrMain}
                      onChange={(e) => setScanCidrMain(e.target.value)}
                      placeholder="45.90.34.0/24"
                      slotProps={{ htmlInput: { spellCheck: false } }}
                    />
                  </Grid>
                  <Grid size={{ xs: 12, sm: 4 }}>
                    <Field
                      label="Сеть AUX"
                      value={scanCidrAux}
                      onChange={(e) => setScanCidrAux(e.target.value)}
                      placeholder="138.249.0.0/24"
                      slotProps={{ htmlInput: { spellCheck: false } }}
                    />
                  </Grid>
                  <Grid size={{ xs: 12, sm: 4 }} sx={{ display: 'flex' }}>
                    <ActionButton
                      variant="outlined"
                      fullWidth
                      loading={rankBusy}
                      startIcon={<Search size={14} />}
                      onClick={() => void scanAndRank()}
                      disabled={!scanCidrMain.trim() || !mainId || !auxId}
                      sx={{ flex: 1, whiteSpace: 'nowrap' }}
                    >
                      {rankBusy ? '…' : 'Сканировать'}
                    </ActionButton>
                  </Grid>
                </Grid>
                {rankBusy && (
                  <Box sx={{ mt: 1.5 }}>
                    <LinearProgress />
                    <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 0.5 }}>
                      {scanProgress
                        ? `Скан ${scanProgress.cidr}: ${scanProgress.scanned}/${scanProgress.total} · найдено ${scanProgress.found}`
                        : 'Подготовка…'}
                      {probeProgress
                        ? ` · проверка ${probeProgress.done}/${probeProgress.total}: ${probeProgress.domain}`
                        : ''}
                    </Typography>
                    <Button size="small" onClick={cancelRank} sx={{ mt: 0.5 }}>
                      Остановить
                    </Button>
                  </Box>
                )}
                {rankResults.length > 0 && (
                  <Stack spacing={0.75} sx={{ mt: 1.5 }}>
                    <Notice severity={autoAddedDomains.length ? 'success' : 'info'}>
                      {autoAddedDomains.length
                        ? `Топ-${autoAddedDomains.length} автоматически добавлены в пул и сохранены на MAIN. Кликать по ним не нужно — кнопка «В пул» доступна только для остальных найденных доменов.`
                        : 'Автоматически добавлять нечего: ни один домен не прошёл проверку с MAIN/AUX.'}
                    </Notice>
                    {rankResults.slice(0, 30).map((item) => {
                      const inPool = resolvedCandidateSet.has(item.domain);
                      const autoAdded = autoAddedDomains.includes(item.domain);
                      return (
                        <Paper variant="outlined" key={item.domain} sx={{ p: 1, px: 1.5 }}>
                          <Stack
                            direction={{ xs: 'column', md: 'row' }}
                            spacing={1}
                            sx={{ alignItems: { xs: 'flex-start', md: 'center' } }}
                          >
                            <Typography
                              variant="body2"
                              sx={{ fontFamily: 'monospace', flex: 1, minWidth: 0, overflowWrap: 'anywhere' }}
                            >
                              {item.domain}
                            </Typography>
                            <StatusChip
                              tone={item.score > 0 ? 'green' : 'red'}
                              label={item.score === 2 ? 'MAIN+AUX' : item.score === 1 ? '1 сервер' : 'нет'}
                            />
                            <Typography variant="caption" color="text.secondary">
                              MAIN:{' '}
                              {item.main
                                ? item.main.ok
                                  ? `OK ${item.main.latencyMs ?? '—'} мс`
                                  : 'FAIL'
                                : '—'}{' '}
                              · AUX:{' '}
                              {item.aux
                                ? item.aux.ok
                                  ? `OK ${item.aux.latencyMs ?? '—'} мс`
                                  : 'FAIL'
                                : '—'}
                            </Typography>
                            {inPool ? (
                              <Typography
                                variant="caption"
                                color="success.main"
                                sx={{
                                  display: 'inline-flex',
                                  alignItems: 'center',
                                  gap: 0.5,
                                  whiteSpace: 'nowrap',
                                }}
                              >
                                <Check size={14} />
                                {autoAdded ? 'добавлен автоматически' : 'уже в пуле'}
                              </Typography>
                            ) : (
                              <Button
                                size="small"
                                startIcon={<Plus size={14} />}
                                onClick={() => addRankedCandidate(item.domain)}
                              >
                                В пул
                              </Button>
                            )}
                          </Stack>
                        </Paper>
                      );
                    })}
                  </Stack>
                )}
              </Paper>

              <Grid container spacing={2}>
                <Grid size={{ xs: 12, md: 6 }}>
                  <SniEditor
                    title="SNI для клиентов → MAIN"
                    description="Кандидат проверяется с MAIN. При смене после установки обновляется клиентский inbound 3x-ui и ссылка подключения."
                    value={form.clientSni}
                    onChange={(value) => {
                      setForm({ ...form, clientSni: value });
                      setClientProbe(null);
                    }}
                    server={servers.find((server) => server.id === mainId)}
                    result={clientProbe}
                    probeAction="sni-probe-client"
                    applyAction="sni-apply-client"
                    onProbe={() => {
                      const selected = servers.find((server) => server.id === mainId);
                      return selected
                        ? onProbeSni(selected.id, form.clientSni).then(setClientProbe)
                        : undefined;
                    }}
                    candidates={resolvedCandidates}
                    canApply={Boolean(
                      cascade &&
                      cascade.mainServerId === mainId &&
                      cascade.auxServerId === auxId &&
                      clientProbe?.ok &&
                      clientProbe.serverId === mainId &&
                      clientProbe.sni === form.clientSni.trim().toLowerCase(),
                    )}
                    applyLabel={
                      mainDeployState?.status === 'ready' ? 'Применить на MAIN' : 'Сохранить проверенный SNI'
                    }
                    onApply={() => onApplySni('client', form.clientSni)}
                  />
                </Grid>
                <Grid size={{ xs: 12, md: 6 }}>
                  <SniEditor
                    title="SNI для MAIN → AUX"
                    description="Менять можно свободно: этот SNI используется только между MAIN и AUX, клиентские ссылки не меняются. Кандидат проверяется с AUX; при смене обновляются inbound AUX и outbound MAIN, коннект прервётся (перезапуск Xray) — выполняйте с выключенным VPN."
                    value={form.auxSni}
                    onChange={(value) => {
                      setForm({ ...form, auxSni: value });
                      setAuxProbe(null);
                    }}
                    server={servers.find((server) => server.id === auxId)}
                    result={auxProbe}
                    probeAction="sni-probe-aux"
                    applyAction="sni-apply-aux"
                    onProbe={() => {
                      const selected = servers.find((server) => server.id === auxId);
                      return selected ? onProbeSni(selected.id, form.auxSni).then(setAuxProbe) : undefined;
                    }}
                    candidates={resolvedCandidates}
                    canApply={Boolean(
                      cascade &&
                      cascade.mainServerId === mainId &&
                      cascade.auxServerId === auxId &&
                      auxProbe?.ok &&
                      auxProbe.serverId === auxId &&
                      auxProbe.sni === form.auxSni.trim().toLowerCase(),
                    )}
                    applyLabel={
                      auxDeployState?.status === 'ready'
                        ? mainDeployState?.status === 'ready'
                          ? 'Применить на AUX и MAIN'
                          : 'Применить на AUX'
                        : 'Сохранить проверенный SNI'
                    }
                    onApply={() => onApplySni('aux', form.auxSni)}
                  />
                </Grid>
                <Grid size={{ xs: 12, md: 6 }}>
                  <SniEditor
                    title="Cover target для клиентского inbound MAIN"
                    description="Меняется только Reality target на MAIN. Клиентский SNI, ключи и ссылка подключения не меняются — клиентам не нужно обновлять конфиг. Домен проверяется с MAIN."
                    value={form.clientCoverTarget ?? form.clientSni}
                    onChange={(value) => {
                      setForm({ ...form, clientCoverTarget: value });
                      setCoverProbe(null);
                    }}
                    server={servers.find((server) => server.id === mainId)}
                    result={coverProbe}
                    probeAction="sni-probe-cover"
                    applyAction="sni-apply-cover"
                    onProbe={() => {
                      const selected = servers.find((server) => server.id === mainId);
                      const value = form.clientCoverTarget ?? form.clientSni;
                      return selected ? onProbeSni(selected.id, value).then(setCoverProbe) : undefined;
                    }}
                    candidates={resolvedCandidates}
                    canApply={Boolean(
                      cascade &&
                      cascade.mainServerId === mainId &&
                      cascade.auxServerId === auxId &&
                      coverProbe?.ok &&
                      coverProbe.serverId === mainId &&
                      coverProbe.sni === (form.clientCoverTarget ?? form.clientSni).trim().toLowerCase(),
                    )}
                    applyLabel={
                      mainDeployState?.status === 'ready'
                        ? 'Заменить target на MAIN'
                        : 'Сохранить cover target'
                    }
                    onApply={() => onApplyCoverTarget(form.clientCoverTarget ?? form.clientSni)}
                  />
                </Grid>
              </Grid>

              <Divider sx={{ my: 2 }} />
              <Stack
                direction={{ xs: 'column', sm: 'row' }}
                spacing={1}
                sx={{ justifyContent: 'space-between', mb: 1 }}
              >
                <Box>
                  <Typography variant="subtitle2" sx={{ fontWeight: 700 }}>
                    Пул кандидатов SNI / cover target
                  </Typography>
                  <Typography variant="caption" color="text.secondary">
                    Один домен в строке. Текущий clientSni сохраняется в пуле автоматически, а timeweb.com
                    добавляется последним — только как резервный вариант после остальных кандидатов.
                  </Typography>
                </Box>
                <Stack direction="row" spacing={1} useFlexGap sx={{ flexWrap: 'wrap' }}>
                  <ActionButton
                    variant="text"
                    size="small"
                    loading={poolBusy}
                    startIcon={<Save size={14} />}
                    onClick={() => void savePoolOnMain()}
                    disabled={!mainId}
                  >
                    Сохранить пул на MAIN
                  </ActionButton>
                  <ActionButton
                    variant="outlined"
                    size="small"
                    loading={candidateBusy}
                    startIcon={<ListChecks size={14} />}
                    onClick={() => void checkCandidates()}
                    disabled={!mainId}
                  >
                    {candidateBusy ? 'Проверяю…' : 'Проверить всех с MAIN'}
                  </ActionButton>
                </Stack>
              </Stack>
              <TextField
                fullWidth
                size="small"
                multiline
                minRows={4}
                value={(form.coverTargetCandidates ?? COVER_TARGET_CANDIDATES).join('\n')}
                onChange={(e) => updateCandidates(e.target.value)}
                slotProps={{ htmlInput: { spellCheck: false } }}
                placeholder={'scanner-result.example\nanother.example'}
              />
              <Typography variant="caption" color="text.secondary" component="div" sx={{ mt: 1 }}>
                Вставьте домены из RealiTLScanner. Проверка выполняется с MAIN: TLS 1.3, h2 и валидный
                сертификат обязательны.
              </Typography>
              {candidateResults.length > 0 && (
                <Stack spacing={0.75} sx={{ mt: 1.5 }}>
                  {candidateResults.map((item) => (
                    <Paper variant="outlined" key={item.sni} sx={{ p: 1, px: 1.5 }}>
                      <Stack
                        direction={{ xs: 'column', md: 'row' }}
                        spacing={1}
                        sx={{ alignItems: { xs: 'flex-start', md: 'center' } }}
                      >
                        <Typography
                          variant="body2"
                          sx={{ fontFamily: 'monospace', flex: 1, minWidth: 0, overflowWrap: 'anywhere' }}
                        >
                          {item.sni}
                        </Typography>
                        <StatusChip tone={item.ok ? 'green' : 'red'} label={item.ok ? 'OK' : 'FAIL'} />
                        <Typography variant="caption" color="text.secondary">
                          TLS {item.tlsVersion ?? '—'} · ALPN {item.alpn ?? '—'} · {item.latencyMs ?? '—'} мс
                        </Typography>
                        <ActionButton
                          variant="text"
                          size="small"
                          startIcon={<Check size={14} />}
                          disabled={!item.ok}
                          action={`cover-target-${item.sni}`}
                          onClick={() => onApplyCoverTarget(item.sni)}
                        >
                          Сделать target
                        </ActionButton>
                      </Stack>
                    </Paper>
                  ))}
                </Stack>
              )}
            </SectionCard>

            <Paper sx={{ p: 2 }}>
              <Stack
                direction={{ xs: 'column', sm: 'row' }}
                spacing={1.5}
                sx={{ alignItems: { xs: 'stretch', sm: 'center' }, justifyContent: 'space-between' }}
              >
                <Box>
                  <Typography variant="body2" sx={{ fontWeight: 700, color: 'success.main' }}>
                    Fail-closed включён
                  </Typography>
                  <Typography variant="caption" color="text.secondary">
                    Если AUX недоступен, внешний трафик не должен незаметно выходить через MAIN.
                  </Typography>
                </Box>
                <ActionButton
                  variant="contained"
                  action="cascade-save"
                  startIcon={<Save size={15} />}
                  disabled={!canSave}
                  onClick={() => void onSave(form, mainId, auxId).then(() => {})}
                >
                  Сохранить параметры
                </ActionButton>
              </Stack>
            </Paper>
          </Stack>
        </Grid>

        <Grid size={{ xs: 12, lg: 4 }}>
          <Stack spacing={2}>
            <SectionCard
              title="Безопасность — обязательный этап"
              action={
                <Box sx={{ color: 'success.main', display: 'flex' }}>
                  <ShieldCheck size={20} />
                </Box>
              }
            >
              <Typography variant="body2" color="text.secondary" sx={{ mb: 1.5 }}>
                После preflight оба VPS проходят базовую настройку: обновления, SSH, UFW, fail2ban, sysctl и
                автоматические security-обновления.
              </Typography>
              <Stack component="ul" spacing={0.5} sx={{ pl: 2.5, m: 0, mb: 2 }}>
                <Typography component="li" variant="body2">
                  SSH по паролю остаётся включён
                </Typography>
                <Typography component="li" variant="body2">
                  Открывается фактический SSH-порт
                </Typography>
                <Typography component="li" variant="body2">
                  Firewall: deny incoming
                </Typography>
                <Typography component="li" variant="body2">
                  Fail2ban: 3 попытки, прогрессивный бан
                </Typography>
              </Stack>
              <ActionButton
                variant="outlined"
                fullWidth
                action="hardening-preview"
                onClick={onHarden}
                startIcon={<Shield size={15} />}
                disabled={servers.length === 0}
              >
                Открыть план харденинга
              </ActionButton>
            </SectionCard>

            <SectionCard
              title="Пошаговый автоматический деплой"
              action={
                <Box sx={{ color: 'text.secondary', display: 'flex' }}>
                  <CircleHelp size={20} />
                </Box>
              }
            >
              <DeployStep
                index={1}
                title="Этап 1 · AUX"
                subtitle="Xray · VLESS Reality · hardening · firewall"
                status={auxDeployState}
              />
              {auxDeployState && (
                <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mb: 1 }}>
                  {auxDeployState.message}
                  {auxDeployState.finishedAt ? ` · ${fmtDate(auxDeployState.finishedAt)}` : ''}
                </Typography>
              )}
              <ActionButton
                variant="contained"
                fullWidth
                action="deploy-aux"
                onClick={onDeployAux}
                startIcon={<Play size={15} />}
                disabled={
                  !canSave ||
                  !cascade ||
                  cascade.mainServerId !== mainId ||
                  cascade.auxServerId !== auxId ||
                  !auxOptions.some((s) => s.id === auxId && s.hostKeyFingerprint)
                }
              >
                {auxDeployState?.status === 'ready' ? 'Повторить этап AUX' : 'Установить и проверить AUX'}
              </ActionButton>
              <Divider sx={{ my: 2 }} />
              <DeployStep
                index={2}
                title="Этап 2 · MAIN"
                subtitle="3x-ui · выключенный inbound · outbound AUX"
                status={mainDeployState}
              />
              {mainDeployState && (
                <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mb: 1 }}>
                  {mainDeployState.message}
                  {mainDeployState.finishedAt ? ` · ${fmtDate(mainDeployState.finishedAt)}` : ''}
                </Typography>
              )}
              <ActionButton
                variant="contained"
                fullWidth
                action="deploy-main"
                onClick={onDeployMain}
                startIcon={<Play size={15} />}
                disabled={
                  !canSave ||
                  !cascade ||
                  cascade.mainServerId !== mainId ||
                  cascade.auxServerId !== auxId ||
                  auxDeployState?.status !== 'ready' ||
                  !mainOptions.some((s) => s.id === mainId && s.hostKeyFingerprint) ||
                  !auxOptions.some((s) => s.id === auxId && s.hostKeyFingerprint)
                }
              >
                {mainDeployState?.status === 'ready' ? 'Повторить этап MAIN' : 'Установить и проверить MAIN'}
              </ActionButton>
              <Divider sx={{ my: 2 }} />
              <DeployStep
                index={3}
                title="Этап 3 · Активация каскада"
                subtitle="Routing · DNS · клиент · firewall · E2E"
                status={stage3DeployState}
              />
              {stage3DeployState && (
                <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mb: 1 }}>
                  {stage3DeployState.message}
                  {stage3DeployState.finishedAt ? ` · ${fmtDate(stage3DeployState.finishedAt)}` : ''}
                </Typography>
              )}
              <ActionButton
                variant="contained"
                fullWidth
                action="deploy-stage3"
                onClick={onDeployStage3}
                startIcon={<Play size={15} />}
                disabled={
                  !canSave ||
                  !cascade ||
                  !stage3ConfigurationSaved ||
                  auxDeployState?.status !== 'ready' ||
                  mainDeployState?.status !== 'ready' ||
                  !mainOptions.some((s) => s.id === mainId && s.hostKeyFingerprint) ||
                  !auxOptions.some((s) => s.id === auxId && s.hostKeyFingerprint) ||
                  stage3DeployState?.status === 'running'
                }
              >
                {stage3DeployState?.status === 'ready' ? 'Проверить активный каскад' : 'Запустить Stage 3'}
              </ActionButton>
              {!stage3ConfigurationSaved && (
                <Notice severity="warning" sx={{ mt: 1.5 }}>
                  Сначала сохраните изменённые параметры каскада. Stage 3 применяет только сохранённые
                  настройки.
                </Notice>
              )}
              <Typography variant="caption" color="text.secondary" component="div" sx={{ mt: 1.5 }}>
                Stage 3 откроет только TCP {form.clientPort} на MAIN и включит клиентский inbound после
                проверки конфигурации. Панель останется закрытой извне.
              </Typography>
            </SectionCard>

            {(deployProgress.length > 0 || busy) && (
              <SectionCard
                title="Ход деплоя"
                action={
                  <Box sx={{ color: 'text.secondary', display: 'flex' }}>
                    <Activity size={20} />
                  </Box>
                }
              >
                <Stack spacing={1}>
                  {deployProgress.slice(-8).map((item, index) => (
                    <Stack
                      key={`${item.step}-${item.at}-${index}`}
                      direction="row"
                      spacing={1}
                      sx={{ alignItems: 'flex-start' }}
                    >
                      <Box
                        sx={{
                          width: 8,
                          height: 8,
                          mt: 0.75,
                          borderRadius: '50%',
                          flexShrink: 0,
                          bgcolor:
                            item.status === 'success'
                              ? 'success.main'
                              : item.status === 'error'
                                ? 'error.main'
                                : item.status === 'warning'
                                  ? 'warning.main'
                                  : 'info.main',
                        }}
                      />
                      <Box sx={{ flex: 1, minWidth: 0 }}>
                        <Typography variant="body2" sx={{ fontWeight: 600 }}>
                          {item.step}
                        </Typography>
                        <Typography variant="caption" color="text.secondary">
                          {item.message}
                        </Typography>
                      </Box>
                      <Typography variant="caption" color="text.secondary">
                        {new Date(item.at).toLocaleTimeString('ru-RU')}
                      </Typography>
                    </Stack>
                  ))}
                </Stack>
              </SectionCard>
            )}

            {deployInfo?.status === 'ready' && (
              <SectionCard
                title="Последний деплой успешен"
                subtitle={fmtDate(deployInfo.deployedAt)}
                action={
                  <Box sx={{ color: 'success.main', display: 'flex' }}>
                    <CheckCircle2 size={20} />
                  </Box>
                }
              >
                <Button
                  variant="outlined"
                  fullWidth
                  startIcon={<QrCode size={15} />}
                  onClick={() => useAppStore.getState().setPage('clients')}
                >
                  Открыть данные клиента
                </Button>
              </SectionCard>
            )}
          </Stack>
        </Grid>
      </Grid>
    </>
  );
}

function DeployStep({
  index,
  title,
  subtitle,
  status,
}: {
  index: number;
  title: string;
  subtitle: string;
  status: { status: string } | null;
}) {
  const tone = status?.status === 'ready' ? 'green' : status?.status === 'incomplete' ? 'red' : 'yellow';
  const label =
    status?.status === 'ready'
      ? 'Готово'
      : status?.status === 'incomplete'
        ? 'Ошибка'
        : status?.status === 'running'
          ? 'Выполняется'
          : 'Ожидает';
  return (
    <Stack direction="row" spacing={1.5} sx={{ alignItems: 'center', mb: 1.5 }}>
      <Box
        sx={{
          width: 28,
          height: 28,
          borderRadius: '50%',
          display: 'grid',
          placeItems: 'center',
          flexShrink: 0,
          bgcolor: 'action.hover',
          typography: 'caption',
          fontWeight: 700,
        }}
      >
        {index}
      </Box>
      <Box sx={{ flex: 1, minWidth: 0 }}>
        <Typography variant="body2" sx={{ fontWeight: 700 }}>
          {title}
        </Typography>
        <Typography variant="caption" color="text.secondary">
          {subtitle}
        </Typography>
      </Box>
      <StatusChip tone={tone} label={label} />
    </Stack>
  );
}

function SniEditor({
  title,
  description,
  value,
  onChange,
  server,
  result,
  probeAction,
  applyAction,
  onProbe,
  candidates,
  canApply,
  applyLabel,
  onApply,
}: {
  title: string;
  description: string;
  value: string;
  onChange: (value: string) => void;
  server?: ServerRecord;
  result: SniProbeResult | null;
  probeAction: string;
  applyAction: string;
  onProbe: () => void;
  candidates: string[];
  canApply: boolean;
  applyLabel: string;
  onApply: () => void;
}) {
  const matchesCurrent = result?.serverId === server?.id && result?.sni === value.trim().toLowerCase();
  return (
    <Paper variant="outlined" sx={{ p: 2, height: '100%' }}>
      <Stack spacing={1.5}>
        <Stack direction="row" spacing={1} sx={{ alignItems: 'flex-start', justifyContent: 'space-between' }}>
          <Box sx={{ minWidth: 0 }}>
            <Typography variant="subtitle2" sx={{ fontWeight: 700 }}>
              {title}
            </Typography>
            <Typography variant="caption" color="text.secondary" component="div">
              {description}
            </Typography>
          </Box>
          <StatusChip
            tone={matchesCurrent && result?.ok ? 'green' : matchesCurrent ? 'red' : 'gray'}
            label={matchesCurrent ? (result?.ok ? 'Проверен' : 'Не прошёл') : 'Не проверен'}
          />
        </Stack>
        <Field
          label="Домен SNI"
          value={value}
          onChange={(event) => onChange(event.target.value)}
          placeholder="example.com"
          slotProps={{ htmlInput: { autoCapitalize: 'none', autoCorrect: 'off', spellCheck: false } }}
        />
        <Box>
          <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mb: 0.75 }}>
            Кандидаты из списка и текущий default
          </Typography>
          <Stack direction="row" spacing={0.5} useFlexGap sx={{ flexWrap: 'wrap' }}>
            {candidates.map((candidate) => (
              <Chip
                key={candidate}
                size="small"
                variant={value === candidate ? 'filled' : 'outlined'}
                color={value === candidate ? 'primary' : 'default'}
                label={candidate}
                onClick={() => onChange(candidate)}
              />
            ))}
          </Stack>
        </Box>
        <Stack direction="row" spacing={1} useFlexGap sx={{ flexWrap: 'wrap' }}>
          <ActionButton
            variant="outlined"
            size="small"
            action={probeAction}
            onClick={onProbe}
            startIcon={<Activity size={14} />}
            disabled={!server?.hostKeyFingerprint || !value.trim()}
          >{`Проверить с ${server?.role === 'main' ? 'MAIN' : 'AUX'}`}</ActionButton>
          {canApply && (
            <ActionButton
              variant="contained"
              size="small"
              action={applyAction}
              onClick={onApply}
              startIcon={<Check size={14} />}
            >
              {applyLabel}
            </ActionButton>
          )}
        </Stack>
        {!server && (
          <Typography variant="caption" color="warning.main">
            Сначала выберите сервер.
          </Typography>
        )}
        {server && !server.hostKeyFingerprint && (
          <Typography variant="caption" color="warning.main">
            Сначала подтвердите SSH host key этого сервера.
          </Typography>
        )}
        {result && result.sni === value.trim().toLowerCase() && (
          <Paper variant="outlined" sx={{ p: 1.5, borderColor: result.ok ? 'success.main' : 'error.main' }}>
            <Typography variant="subtitle2" color={result.ok ? 'success.main' : 'error.main'}>
              {result.ok ? 'Техническая проверка пройдена' : 'SNI не прошёл проверку'}
            </Typography>
            <Typography variant="caption" component="div" color="text.secondary" sx={{ mb: 1 }}>
              {result.message}
            </Typography>
            <Stack spacing={0.5}>
              {[
                ['DNS', result.dnsAddresses.join(', ') || 'нет ответа'],
                ['TLS', result.tlsVersion ?? 'не подтверждён'],
                ['ALPN', result.alpn ?? 'не согласован'],
                ['Сертификат', result.certificateVerified ? 'проверен' : 'не подтверждён'],
                ['Субъект', result.certificateSubject ?? '—'],
                ['Издатель', result.certificateIssuer ?? '—'],
                ['Срок', result.certificateNotAfter ?? '—'],
                ['Время', result.latencyMs == null ? '—' : `${result.latencyMs} мс`],
              ].map(([key, valueText]) => (
                <Stack key={key} direction="row" spacing={1}>
                  <Typography variant="caption" color="text.secondary" sx={{ minWidth: 80 }}>
                    {key}
                  </Typography>
                  <Typography variant="caption" sx={{ overflowWrap: 'anywhere' }}>
                    {valueText}
                  </Typography>
                </Stack>
              ))}
            </Stack>
          </Paper>
        )}
      </Stack>
    </Paper>
  );
}
