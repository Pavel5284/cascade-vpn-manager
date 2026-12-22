import React, { useEffect, useState } from 'react';
import {
  AppBar,
  Avatar,
  Box,
  Button,
  CircularProgress,
  Divider,
  Drawer,
  IconButton,
  List,
  ListItemButton,
  ListItemIcon,
  ListItemText,
  Paper,
  Stack,
  TextField,
  Toolbar,
  Tooltip,
  Typography,
  useMediaQuery,
  useTheme,
} from '@mui/material';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  Copy,
  FileText,
  GitBranch,
  LayoutDashboard,
  Menu,
  Moon,
  Network,
  Pencil,
  Plus,
  QrCode,
  Save,
  Server,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Trash2,
} from 'lucide-react';
import { useAppStore } from './store/useAppStore';
import type {
  AppSettings,
  AuxDeployState,
  AuxPrecheckReport,
  CascadeSettings,
  CoverAutoStatus,
  DeployInfo,
  DeployProgress,
  HostKeyInspection,
  LinkThroughputReport,
  MainDeployState,
  PageId,
  PreflightReport,
  ProfileRecord,
  ServerDraft,
  ServerRecord,
  ServerHealthReport,
  ServerMetrics,
  SniProbeResult,
  SniTarget,
  Stage3DeployState,
  VpnAvailabilityEvent,
} from '@shared/types';
import { ActionButton, Field, Modal, Notice, SelectField, StatusChip, Toaster, ToggleRow } from './ui';
import { errorText, fmtDate } from './format';
import { DashboardPage } from './pages/DashboardPage';
import { ServersPage } from './pages/ServersPage';
import { WizardPage } from './pages/WizardPage';
import { RoutingPage } from './pages/RoutingPage';
import { MonitorPage } from './pages/MonitorPage';
import { ClientsPage } from './pages/ClientsPage';
import { SecurityPage } from './pages/SecurityPage';
import { LogsPage } from './pages/LogsPage';
import { SettingsPage } from './pages/SettingsPage';

const drawerWidth = 272;

const navItems: Array<{ id: PageId; label: string; icon: typeof LayoutDashboard }> = [
  { id: 'dashboard', label: 'Обзор', icon: LayoutDashboard },
  { id: 'servers', label: 'Серверы', icon: Server },
  { id: 'wizard', label: 'Мастер каскада', icon: GitBranch },
  { id: 'routing', label: 'Маршрутизация', icon: Network },
  { id: 'monitor', label: 'Мониторинг', icon: Activity },
  { id: 'clients', label: 'Клиенты', icon: QrCode },
  { id: 'security', label: 'Безопасность', icon: ShieldCheck },
  { id: 'logs', label: 'Журнал', icon: FileText },
  { id: 'settings', label: 'Настройки', icon: Settings },
];

const initialDraft: ServerDraft = {
  label: '',
  role: 'main',
  host: '',
  publicHost: '',
  sshPort: 22,
  sshUser: 'root',
  password: '',
};

export default function App() {
  const theme = useTheme();
  const isMobile = useMediaQuery(theme.breakpoints.down('md'));
  const {
    page,
    setPage,
    profile,
    profiles,
    servers,
    setServers,
    cascade,
    setCascade,
    settings,
    setSettings,
    events,
    setEvents,
    cryptoAvailable,
    setCryptoAvailable,
    busy,
    setBusy,
    notify,
  } = useAppStore();
  const linkCheck = useAppStore((state) => state.linkCheck);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [version, setVersion] = useState('0.1.23');
  const [deployInfo, setDeployInfo] = useState<DeployInfo | null>(null);
  const [auxDeployState, setAuxDeployState] = useState<AuxDeployState | null>(null);
  const [mainDeployState, setMainDeployState] = useState<MainDeployState | null>(null);
  const [stage3DeployState, setStage3DeployState] = useState<Stage3DeployState | null>(null);
  const [serverHealth, setServerHealth] = useState<ServerHealthReport | null>(null);
  const [serverMetrics, setServerMetrics] = useState<ServerMetrics[] | null>(null);
  const [metricsLoading, setMetricsLoading] = useState(false);
  const [linkSpeed, setLinkSpeed] = useState<LinkThroughputReport | null>(null);
  const [linkSpeedLoading, setLinkSpeedLoading] = useState(false);
  const [vpnEvents, setVpnEvents] = useState<VpnAvailabilityEvent[]>([]);
  const [coverAutoStatus, setCoverAutoStatus] = useState<CoverAutoStatus | null>(null);
  const [deployProgress, setDeployProgress] = useState<DeployProgress[]>([]);
  const [showServerModal, setShowServerModal] = useState(false);
  const [serverDraft, setServerDraft] = useState<ServerDraft>(initialDraft);
  const [publicHostEditor, setPublicHostEditor] = useState<{ server: ServerRecord; value: string } | null>(
    null,
  );
  const [showReplaceMain, setShowReplaceMain] = useState(false);
  const [replaceMainId, setReplaceMainId] = useState('');
  const [replaceMainHardening, setReplaceMainHardening] = useState(true);
  const [parallelMainServer, setParallelMainServer] = useState<ServerRecord | null>(null);
  const [showReplaceAux, setShowReplaceAux] = useState(false);
  const [replaceAuxId, setReplaceAuxId] = useState('');
  const [auxPrecheck, setAuxPrecheck] = useState<AuxPrecheckReport | null>(null);
  const [hostInspection, setHostInspection] = useState<HostKeyInspection | null>(null);
  const [pendingServerId, setPendingServerId] = useState<string | null>(null);
  const [preflight, setPreflight] = useState<PreflightReport | null>(null);
  const [showPreflight, setShowPreflight] = useState(false);
  const [hardeningPreview, setHardeningPreview] = useState<{
    ssh: string;
    fail2ban: string;
    sysctl: string;
    firewall: string;
  } | null>(null);
  const [showHardening, setShowHardening] = useState(false);
  const [showSecurityConfirm, setShowSecurityConfirm] = useState(false);
  const [monitoring, setMonitoring] = useState(false);
  const [currentTime, setCurrentTime] = useState(new Date());
  const [notice, setNotice] = useState<string | null>(null);
  const [showProfileModal, setShowProfileModal] = useState(false);
  const [newProfileName, setNewProfileName] = useState('');
  const [renamingProfile, setRenamingProfile] = useState<ProfileRecord | null>(null);
  const [renameValue, setRenameValue] = useState('');

  const mainServer = servers.find((s) => s.role === 'main');
  const auxServer = servers.find((s) => s.role === 'aux');
  const readyCount = servers.filter((s) => s.status === 'ready').length;
  const title = navItems.find((item) => item.id === page)?.label ?? 'Обзор';

  async function refresh() {
    const [
      serverList,
      currentCascade,
      eventList,
      vpnAvailabilityList,
      appSettings,
      versionValue,
      cryptoOk,
      mainState,
      auxState,
      stage3State,
      currentDeployInfo,
      profileList,
      currentProfile,
      coverStatus,
    ] = await Promise.all([
      window.cascade.servers.list(),
      window.cascade.cascades.get(),
      window.cascade.events.list(),
      window.cascade.monitor.vpnAvailability(),
      window.cascade.app.getSettings(),
      window.cascade.app.getVersion(),
      window.cascade.app.cryptoAvailable(),
      window.cascade.deploy.mainInfo(),
      window.cascade.deploy.auxInfo(),
      window.cascade.deploy.stage3Info(),
      window.cascade.deploy.info(),
      window.cascade.profiles.list(),
      window.cascade.profiles.current(),
      window.cascade.deploy.coverAutoStatus().catch(() => null),
    ]);
    setServers(serverList);
    setCascade(currentCascade);
    setEvents(eventList);
    setVpnEvents(vpnAvailabilityList);
    setSettings(appSettings);
    setVersion(versionValue);
    setCryptoAvailable(cryptoOk);
    setMainDeployState(mainState);
    setAuxDeployState(auxState);
    setStage3DeployState(stage3State);
    setDeployInfo(currentDeployInfo);
    useAppStore.getState().setProfiles(profileList);
    useAppStore.getState().setProfile(currentProfile);
    await applyCoverAutoUpdate(coverStatus);
  }

  async function applyCoverAutoUpdate(status: CoverAutoStatus | null) {
    if (!status) return;
    setCoverAutoStatus(status);
    const [eventList, currentCascade] = await Promise.all([
      window.cascade.events.list().catch(() => null),
      window.cascade.cascades.get().catch(() => null),
    ]);
    if (eventList) setEvents(eventList);
    if (currentCascade) setCascade(currentCascade);
  }

  useEffect(() => {
    void refresh().catch((e) => notify('error', errorText(e)));
    let mounted = true;
    const unsubscribe = window.cascade.deploy.onProgress((progress) => {
      if (mounted) setDeployProgress((items) => [...items.slice(-39), progress]);
    });
    const unsubscribeCover = window.cascade.deploy.onCoverAutoUpdated((status) => {
      if (mounted) void applyCoverAutoUpdate(status);
    });
    const unsubscribeRecovery = window.cascade.monitor.onRecoveryNote((note) => {
      if (!mounted) return;
      const failed = /не удалось|невозможно|отложено|отключено|не найден/i.test(note);
      notify(failed ? 'warning' : 'success', `Авто-восстановление: ${note}`);
      void refresh().catch(() => undefined);
    });
    void window.cascade.deploy
      .info()
      .then((info) => {
        if (mounted) setDeployInfo(info);
      })
      .catch(() => undefined);
    void window.cascade.deploy
      .auxInfo()
      .then((info) => {
        if (mounted) setAuxDeployState(info);
      })
      .catch(() => undefined);
    void window.cascade.deploy
      .mainInfo()
      .then((info) => {
        if (mounted) setMainDeployState(info);
      })
      .catch(() => undefined);
    void window.cascade.deploy
      .stage3Info()
      .then((info) => {
        if (mounted) setStage3DeployState(info);
      })
      .catch(() => undefined);
    return () => {
      mounted = false;
      unsubscribe();
      unsubscribeCover();
      unsubscribeRecovery();
    };
  }, []);
  useEffect(() => {
    if (!servers.length) return;
    void window.cascade.monitor
      .serverHealth()
      .then(setServerHealth)
      .catch(() => undefined);
  }, [servers.length]);
  useEffect(() => {
    return window.cascade.monitor.onVpnAvailability(() => {
      void window.cascade.monitor
        .vpnAvailability()
        .then(setVpnEvents)
        .catch(() => undefined);
    });
  }, []);
  useEffect(() => {
    if (page === 'monitor' && servers.length) void refreshServerMetrics();
  }, [page, servers.length, profile?.id]);
  useEffect(() => {
    if (page !== 'monitor' || !servers.length) return;
    void refreshLinkSpeed();
    if (!settings.monitoringEnabled) return;
    // Counter sampling is passive (one short SSH read per server), so the same
    // operator-configured interval as the health monitor is safe to reuse.
    const timer = window.setInterval(
      () => void refreshLinkSpeed(),
      Math.max(15, settings.monitorIntervalSec) * 1000,
    );
    return () => window.clearInterval(timer);
  }, [page, servers.length, profile?.id, settings.monitoringEnabled, settings.monitorIntervalSec]);
  useEffect(() => {
    const timer = window.setInterval(() => setCurrentTime(new Date()), 30000);
    return () => window.clearInterval(timer);
  }, []);

  function resetProfileView() {
    setDeployProgress([]);
    setServerHealth(null);
    setPreflight(null);
    setShowPreflight(false);
    setNotice(null);
    setHostInspection(null);
    setPendingServerId(null);
    useAppStore.getState().setLinkCheck(null);
  }

  function requestNewCascade() {
    setNewProfileName(`Каскад ${profiles.length + 1}`);
    setRenamingProfile(null);
    setShowProfileModal(true);
  }

  async function createProfile() {
    const name = newProfileName.trim() || `Каскад ${profiles.length + 1}`;
    setBusy(true);
    try {
      const created = await window.cascade.profiles.create(name);
      setShowProfileModal(false);
      resetProfileView();
      await refresh();
      setPage('wizard');
      notify('success', `Профиль «${created.name}» создан: серверы и параметры пусты.`);
    } catch (error) {
      notify('error', errorText(error));
    } finally {
      setBusy(false);
    }
  }

  async function switchProfile(id: string) {
    if (profile?.id === id) {
      setShowProfileModal(false);
      return;
    }
    setBusy(true);
    try {
      const active = await window.cascade.profiles.switch(id);
      setShowProfileModal(false);
      resetProfileView();
      await refresh();
      notify('success', `Переключено на каскад «${active.name}».`);
    } catch (error) {
      notify('error', errorText(error));
    } finally {
      setBusy(false);
    }
  }

  async function saveProfileRename() {
    if (!renamingProfile) return;
    setBusy(true);
    try {
      await window.cascade.profiles.rename(renamingProfile.id, renameValue.trim());
      setRenamingProfile(null);
      await refresh();
      notify('success', 'Название каскада обновлено.');
    } catch (error) {
      notify('error', errorText(error));
    } finally {
      setBusy(false);
    }
  }

  async function removeProfile(id: string) {
    const target = profiles.find((item) => item.id === id);
    if (
      !target ||
      !window.confirm(
        `Удалить каскад «${target.name}»? Его серверы, настройки и сохранённые секреты будут удалены без возможности восстановления.`,
      )
    )
      return;
    setBusy(true);
    try {
      await window.cascade.profiles.remove(id);
      resetProfileView();
      await refresh();
      notify('success', `Каскад «${target.name}» удалён.`);
    } catch (error) {
      notify('error', errorText(error));
    } finally {
      setBusy(false);
    }
  }

  async function handleSaveServer(event: React.FormEvent) {
    event.preventDefault();
    try {
      setBusy(true);
      const record = await window.cascade.servers.save(serverDraft);
      setPendingServerId(record.id);
      const inspection = await window.cascade.servers.inspectHost(record.id);
      setHostInspection(inspection);
      await refresh();
    } catch (error) {
      notify('error', errorText(error));
    } finally {
      setBusy(false);
    }
  }

  async function replaceMain() {
    if (!replaceMainId) return;
    const target = servers.find((server) => server.id === replaceMainId);
    if (!target) return;
    if (
      !window.confirm(
        `Заменить MAIN на ${target.label} (${target.host})?\n\nКлиентские ключи, UUID, shortId и AUX сохраняются. Старый MAIN будет помечен retired, firewall AUX будет разрешать VPN-порт только с нового MAIN. Если ссылки клиентов были с IP, их придётся выдать заново; с публичным доменом — достаточно обновить DNS.\n\nПродолжить?`,
      )
    )
      return;
    setBusy(true);
    try {
      const result = await window.cascade.deploy.replaceMain(replaceMainId, replaceMainHardening);
      setShowReplaceMain(false);
      await refresh();
      notify('success', `MAIN заменён. Stage 2: ${result.main.message} Stage 3: ${result.stage3.message}`);
    } catch (error) {
      await refresh().catch(() => undefined);
      notify('error', errorText(error));
    } finally {
      setBusy(false);
    }
  }

  async function connectParallelMain() {
    if (!parallelMainServer) return;
    const target = parallelMainServer;
    setBusy(true);
    try {
      const result = await window.cascade.deploy.parallelMain(target.id, true);
      setParallelMainServer(null);
      await refresh();
      if (result.warning) {
        notify('warning', `Параллельный MAIN ${target.host} подключён к AUX, но ${result.warning}`);
      } else {
        notify(
          'success',
          `Параллельный MAIN ${target.host} подключён к общему AUX. Клиентские ключи, UUID, shortId и AUX не изменены.`,
        );
      }
    } catch (error) {
      await refresh().catch(() => undefined);
      notify('error', errorText(error));
    } finally {
      setBusy(false);
    }
  }

  async function syncParallelMain(server: ServerRecord) {
    setBusy(true);
    try {
      const result = await window.cascade.deploy.syncParallelMainClients(server.id);
      await refresh();
      notify(
        'success',
        `Список клиентов синхронизирован на параллельный MAIN ${server.host}: ${result.syncedClients}.`,
      );
    } catch (error) {
      notify('error', errorText(error));
      await refresh().catch(() => undefined);
    } finally {
      setBusy(false);
    }
  }

  async function precheckAuxCandidate() {
    if (!replaceAuxId) return;
    setBusy(true);
    setAuxPrecheck(null);
    try {
      const report = await window.cascade.deploy.precheckAux(replaceAuxId);
      setAuxPrecheck(report);
      if (!report.ok) notify('warning', 'Новый AUX не прошёл предварительную проверку.');
    } catch (error) {
      notify('error', errorText(error));
    } finally {
      setBusy(false);
    }
  }

  async function replaceAux() {
    if (!replaceAuxId) return;
    const target = servers.find((server) => server.id === replaceAuxId);
    if (!target) return;
    if (
      !window.confirm(
        `Заменить AUX на ${target.label} (${target.host})?${target.role === 'retired' ? '\n\nСервер сейчас выведен и будет возвращён в роль AUX.' : ''}\n\nНовый AUX пройдёт Preflight, харденинг и установку Xray. До переключения MAIN приложение проверит реальный проход данных MAIN → новый AUX. MAIN останется на месте, клиентские ключи, UUID, shortId и ссылки не изменятся. Outbound MAIN будет переключён на новый AUX, старый AUX станет retired.\n\nПродолжить?`,
      )
    )
      return;
    setBusy(true);
    try {
      const result = await window.cascade.deploy.replaceAux(replaceAuxId);
      setShowReplaceAux(false);
      setAuxPrecheck(null);
      await refresh();
      notify('success', `AUX заменён. Stage 1: ${result.aux.message} Stage 3: ${result.stage3.message}`);
    } catch (error) {
      await refresh().catch(() => undefined);
      notify('error', errorText(error));
    } finally {
      setBusy(false);
    }
  }

  async function savePublicHost() {
    if (!publicHostEditor) return;
    setBusy(true);
    try {
      await window.cascade.servers.setPublicHost(publicHostEditor.server.id, publicHostEditor.value.trim());
      await refresh();
      setPublicHostEditor(null);
      notify('success', `Публичный домен обновлён: ${publicHostEditor.value.trim() || 'используется IP'}.`);
    } catch (error) {
      notify('error', errorText(error));
    } finally {
      setBusy(false);
    }
  }

  async function confirmHostKey() {
    if (!pendingServerId || !hostInspection) return;
    setBusy(true);
    try {
      await window.cascade.servers.trustHostKey(pendingServerId, hostInspection.fingerprint);
      const result = await window.cascade.servers.test(pendingServerId);
      notify(result.ok ? 'success' : 'warning', result.message);
      setHostInspection(null);
      setPendingServerId(null);
      setShowServerModal(false);
      setServerDraft(initialDraft);
      await refresh();
      if (!cascade && serverDraft.role === 'main') {
        const draftProfileId = profile?.id;
        try {
          const remote = await window.cascade.state.inspectOnMain();
          if (
            remote.available &&
            window.confirm(
              `На MAIN найдено сохранённое состояние (${remote.createdAt ? fmtDate(remote.createdAt) : 'дата неизвестна'}). Загрузить его и переключиться на восстановленный каскад? Ранее созданные каскады останутся доступны.`,
            )
          ) {
            await window.cascade.state.restoreFromMain({ mode: 'merge', dropProfileId: draftProfileId });
            resetProfileView();
            await refresh();
            notify('success', 'Состояние с MAIN объединено с локальными данными.');
          }
        } catch {
          /* отсутствие копии на MAIN или неверный пароль — нормальный случай */
        }
      }
    } catch (error) {
      notify('error', errorText(error));
    } finally {
      setBusy(false);
    }
  }

  async function checkServer(id: string) {
    setBusy(true);
    try {
      const result = await window.cascade.servers.test(id);
      notify(result.ok ? 'success' : 'error', result.message);
      await refresh();
    } catch (error) {
      notify('error', errorText(error));
    } finally {
      setBusy(false);
    }
  }

  async function openPreflight(server: ServerRecord) {
    setBusy(true);
    try {
      const result = await window.cascade.servers.preflight(server.id);
      setPreflight(result);
      setShowPreflight(true);
      await refresh();
      notify(
        result.ok ? 'success' : 'warning',
        result.ok
          ? `Preflight ${server.label}: проверки пройдены.`
          : `Preflight ${server.label}: есть блокирующие проверки.`,
      );
    } catch (error) {
      notify('error', errorText(error));
    } finally {
      setBusy(false);
    }
  }

  async function openHardening() {
    setBusy(true);
    try {
      const preview = await window.cascade.deploy.getHardeningPreview();
      setHardeningPreview(preview);
      setShowHardening(true);
    } catch (error) {
      notify('error', errorText(error));
    } finally {
      setBusy(false);
    }
  }

  async function configureSwap() {
    if (!preflight) return;
    setBusy(true);
    try {
      const result = await window.cascade.servers.ensureSwap(preflight.serverId);
      notify(result.ok ? 'success' : 'warning', result.message);
      const updated = await window.cascade.servers.preflight(preflight.serverId);
      setPreflight(updated);
      await refresh();
    } catch (error) {
      notify('error', errorText(error));
    } finally {
      setBusy(false);
    }
  }

  async function applyHardening() {
    const selected = [mainServer, auxServer].filter((s): s is ServerRecord => !!s).map((s) => s.id);
    if (selected.length < 1) return notify('warning', 'Сначала добавьте хотя бы один сервер.');
    setShowHardening(false);
    setBusy(true);
    try {
      const result = await window.cascade.deploy.harden(selected);
      await refresh();
      result.results.forEach((item) => notify(item.ok ? 'success' : 'error', item.message));
      if (!result.ok) notify('warning', 'Харденинг остановлен на первом неуспешном сервере.');
      else
        setNotice(
          'Базовый харденинг применён. Следующий этап — установка Xray на AUX и настройка 3x-ui на MAIN.',
        );
    } catch (error) {
      notify('error', errorText(error));
    } finally {
      setBusy(false);
    }
  }

  async function startAuxDeploy() {
    if (!cascade) return notify('warning', 'Сначала сохраните MAIN, AUX и параметры каскада.');
    const selectedMain = servers.find((server) => server.id === cascade.mainServerId);
    const selectedAux = servers.find((server) => server.id === cascade.auxServerId);
    if (!selectedMain || !selectedAux || selectedMain.role !== 'main' || selectedAux.role !== 'aux') {
      return notify(
        'warning',
        'Сохранённая конфигурация не содержит корректную пару MAIN/AUX. Сохраните её заново.',
      );
    }
    if (!selectedAux.hostKeyFingerprint) return notify('warning', 'Сначала подтвердите SSH host key AUX.');
    if (!cryptoAvailable)
      return notify(
        'error',
        'Защищённое постоянное хранилище недоступно. Ключи Reality нельзя безопасно сохранить.',
      );

    setBusy(true);
    let report: PreflightReport;
    try {
      report = await window.cascade.servers.preflight(selectedAux.id);
    } catch (error) {
      setBusy(false);
      return notify('error', `Preflight AUX не выполнен: ${errorText(error)}`);
    }
    if (!report.ok) {
      setBusy(false);
      const failed = report.checks
        .filter((check) => check.ok === false)
        .map((check) => `${check.label}: ${check.value}`)
        .join('; ');
      return notify('error', `AUX не прошёл Preflight. До установки сервер не изменён. ${failed}`);
    }

    const existingNotice = report.xrayInstalled
      ? '\n\nНа AUX уже обнаружен Xray. Приложение сохранит копию текущего config.json в /var/backups/cascade, затем заменит конфигурацию под роль AUX. Более новая версия Xray не будет понижена автоматически.'
      : '';
    const confirmed = window.confirm(
      'ЭТАП 1 ИЗ 3 — ПОДГОТОВКА AUX\n\n' +
        'Программа изменит только AUX: обновит Ubuntu, при необходимости создаст SWAP, применит SSH/UFW/fail2ban/sysctl hardening, может перезагрузить AUX, установит Xray и проверит его конфигурацию.\n\n' +
        `Порт ${cascade.settings.auxPort}/tcp будет разрешён только с IP MAIN (${selectedMain.host}). На MAIN этот этап ничего не устанавливает и не меняет.` +
        existingNotice +
        '\n\nПродолжить?',
    );
    if (!confirmed) {
      setBusy(false);
      return;
    }

    setDeployProgress([]);
    try {
      const result = await window.cascade.deploy.aux();
      setAuxDeployState(result);
      await refresh();
      notify(
        'success',
        'Этап 1 завершён: AUX подготовлен и проверен. Следующий этап — установка MAIN/3x-ui.',
      );
    } catch (error) {
      const state = await window.cascade.deploy.auxInfo().catch(() => null);
      setAuxDeployState(state);
      notify('error', errorText(error));
      await refresh().catch(() => undefined);
    } finally {
      setBusy(false);
    }
  }

  async function startMainDeploy() {
    if (!cascade) return notify('warning', 'Сначала сохраните MAIN, AUX и параметры каскада.');
    const selectedMain = servers.find((server) => server.id === cascade.mainServerId);
    const selectedAux = servers.find((server) => server.id === cascade.auxServerId);
    if (!selectedMain || !selectedAux || selectedMain.role !== 'main' || selectedAux.role !== 'aux') {
      return notify('warning', 'Сохранённая конфигурация не содержит корректную пару MAIN/AUX.');
    }
    if (!selectedMain.hostKeyFingerprint || !selectedAux.hostKeyFingerprint) {
      return notify('warning', 'Сначала подтвердите SSH host key обоих серверов.');
    }
    if (!cryptoAvailable) {
      return notify(
        'error',
        'Защищённое постоянное хранилище недоступно. Секреты MAIN нельзя безопасно сохранить.',
      );
    }

    setBusy(true);
    try {
      const auxState = await window.cascade.deploy.auxInfo();
      if (
        !auxState ||
        auxState.status !== 'ready' ||
        auxState.host !== selectedAux.host ||
        auxState.port !== cascade.settings.auxPort ||
        auxState.sni !== cascade.settings.auxSni
      ) {
        setAuxDeployState(auxState);
        setBusy(false);
        return notify('warning', 'Сначала успешно завершите Stage 1 — AUX для текущих параметров каскада.');
      }

      const report = await window.cascade.servers.preflight(selectedMain.id);
      if (!report.ok) {
        const failed = report.checks
          .filter((check) => check.ok === false)
          .map((check) => `${check.label}: ${check.value}`)
          .join('; ');
        setBusy(false);
        return notify('error', `MAIN не прошёл Preflight. До установки сервер не изменён. ${failed}`);
      }

      const confirmed = window.confirm(
        'ЭТАП 2 ИЗ 3 — ПОДГОТОВКА MAIN\n\n' +
          'Программа изменит только MAIN: выполнит обновление Ubuntu и Hardening, при необходимости перезагрузит сервер, установит 3x-ui и закреплённый Xray, создаст клиентский inbound в выключенном состоянии и добавит AUX outbound.\n\n' +
          'Панель будет слушать только 127.0.0.1 и останется доступна через SSH-туннель. Клиентский порт и финальная маршрутизация останутся выключенными до Stage 3. AUX на этом этапе не переустанавливается.\n\nПродолжить?',
      );
      if (!confirmed) return;

      setDeployProgress([]);
      const result = await window.cascade.deploy.main();
      setMainDeployState(result);
      await refresh();
      notify(
        'success',
        'Stage 2 завершён: MAIN подготовлен. Клиентский inbound и публичный порт остаются выключенными до Stage 3.',
      );
    } catch (error) {
      const state = await window.cascade.deploy.mainInfo().catch(() => null);
      setMainDeployState(state);
      notify('error', errorText(error));
      await refresh().catch(() => undefined);
    } finally {
      setBusy(false);
    }
  }

  async function startStage3Deploy() {
    if (!cascade) return notify('warning', 'Сначала сохраните конфигурацию MAIN и AUX.');
    const selectedMain = servers.find((server) => server.id === cascade.mainServerId);
    const selectedAux = servers.find((server) => server.id === cascade.auxServerId);
    if (!selectedMain || !selectedAux || selectedMain.role !== 'main' || selectedAux.role !== 'aux') {
      return notify('warning', 'Сохранённая конфигурация не содержит корректную пару MAIN/AUX.');
    }
    if (!selectedMain.hostKeyFingerprint || !selectedAux.hostKeyFingerprint) {
      return notify('warning', 'Сначала подтвердите SSH host key обоих серверов.');
    }
    if (!cryptoAvailable)
      return notify('error', 'Защищённое хранилище ОС недоступно. Stage 3 не будет запускаться.');

    setBusy(true);
    try {
      const [auxState, mainState, previousStage] = await Promise.all([
        window.cascade.deploy.auxInfo(),
        window.cascade.deploy.mainInfo(),
        window.cascade.deploy.stage3Info(),
      ]);
      setAuxDeployState(auxState);
      setMainDeployState(mainState);
      setStage3DeployState(previousStage);
      if (
        !auxState ||
        auxState.status !== 'ready' ||
        auxState.host !== selectedAux.host ||
        auxState.port !== cascade.settings.auxPort ||
        auxState.sni !== cascade.settings.auxSni
      ) {
        return notify('warning', 'Stage 1 AUX не подтверждён для текущего адреса, порта и SNI.');
      }
      if (
        !mainState ||
        mainState.status !== 'ready' ||
        mainState.host !== selectedMain.host ||
        mainState.clientPort !== cascade.settings.clientPort
      ) {
        return notify('warning', 'Stage 2 MAIN не подтверждён для текущего сервера и клиентского порта.');
      }
      if (previousStage?.status === 'running') {
        return notify(
          'error',
          'Предыдущий запуск Stage 3 был прерван во время выполнения. Автоматический повтор заблокирован, чтобы не затронуть неизвестное состояние MAIN.',
        );
      }
      if (previousStage?.status === 'incomplete' && previousStage.rollbackConfirmed === false) {
        notify(
          'warning',
          'Предыдущий Stage 3 завершился без подтверждённого отката. Перед повтором приложение выполнит read-only проверку базового состояния MAIN; если она пройдёт, повтор будет разрешён.',
        );
      }

      const confirmed = window.confirm(
        'ЭТАП 3 ИЗ 3 — АКТИВАЦИЯ КАСКАДА\n\n' +
          `MAIN ${selectedMain.host} · AUX ${selectedAux.host}\n` +
          `Клиентский вход: VLESS + Reality, TCP ${cascade.settings.clientPort}\n` +
          `SNI клиента: ${cascade.settings.clientSni}\nSNI MAIN → AUX: ${cascade.settings.auxSni}\n\n` +
          'Программа сохранит резервную копию текущего Xray-шаблона и управляемого inbound 3x-ui, затем применит outbound AUX, правила маршрутизации и DNS через API панели. После проверки включит клиентский inbound и откроет только TCP-порт клиента в UFW. Панель 3x-ui останется доступна только через SSH-туннель. На AUX изменения не вносятся.\n\n' +
          'После применения будет выполнен сквозной тест: временный Xray-клиент на MAIN подключится к MAIN через loopback и запросит https://api.ipify.org через каскад. Этот внешний сервис увидит публичный IP выхода AUX. Проверка подтверждает зарубежный выход через AUX; российский прямой выход проверяется по активным правилам Xray, но не отдельным IP-эхо-тестом.\n\n' +
          'При ошибке приложение попытается восстановить предыдущий Xray-шаблон, выключенное состояние inbound и закрытый клиентский порт. Не закрывайте приложение и SSH-доступ во время операции.\n\nПродолжить?',
      );
      if (!confirmed) return;

      setDeployProgress([]);
      const result = await window.cascade.deploy.stage3();
      setStage3DeployState(result);
      const info = await window.cascade.deploy.info();
      setDeployInfo(info);
      await refresh();
      notify('success', result.message);
    } catch (error) {
      const [state, info] = await Promise.all([
        window.cascade.deploy.stage3Info().catch(() => null),
        window.cascade.deploy.info().catch(() => null),
      ]);
      setStage3DeployState(state);
      setDeployInfo(info);
      notify('error', errorText(error));
      await refresh().catch(() => undefined);
    } finally {
      setBusy(false);
    }
  }

  async function refreshServerMetrics() {
    if (metricsLoading) return;
    setMetricsLoading(true);
    try {
      setServerMetrics(await window.cascade.monitor.serverMetrics());
    } catch (error) {
      notify('error', errorText(error));
    } finally {
      setMetricsLoading(false);
    }
  }

  async function refreshLinkSpeed() {
    if (linkSpeedLoading) return;
    setLinkSpeedLoading(true);
    try {
      setLinkSpeed(await window.cascade.monitor.linkSpeed());
    } catch (error) {
      notify('error', errorText(error));
    } finally {
      setLinkSpeedLoading(false);
    }
  }

  async function checkServerHealth() {
    setBusy(true);
    try {
      const report = await window.cascade.monitor.serverHealth();
      setServerHealth(report);
      setVpnEvents(await window.cascade.monitor.vpnAvailability());
      await applyCoverAutoUpdate(await window.cascade.deploy.coverAutoStatus().catch(() => null));
      notify(
        report.ok ? 'success' : 'warning',
        report.recoveryNote ? `${report.verdict} ${report.recoveryNote}` : report.verdict,
      );
    } catch (error) {
      notify('error', errorText(error));
    } finally {
      setBusy(false);
    }
  }

  async function checkConnectivity() {
    setMonitoring(true);
    setBusy(true);
    try {
      const result = await window.cascade.monitor.pingNow();
      useAppStore.getState().setLinkCheck(result);
      setPage('monitor');
      notify(result.results.every((r) => r.ok) ? 'success' : 'warning', result.verdict);
      await refresh();
    } catch (error) {
      notify('error', errorText(error));
    } finally {
      setMonitoring(false);
      setBusy(false);
    }
  }

  async function removeServer(server: ServerRecord) {
    if (
      !window.confirm(
        `Удалить запись «${server.label}»? Секрет приложения будет удалён из хранилища. Сам VPS не изменится.`,
      )
    )
      return;
    setBusy(true);
    try {
      await window.cascade.servers.remove(server.id);
      await refresh();
      notify('success', 'Запись сервера удалена.');
    } catch (error) {
      notify('error', errorText(error));
    } finally {
      setBusy(false);
    }
  }

  async function applyCoverTarget(target: string) {
    if (!cascade) return notify('warning', 'Сначала сохраните конфигурацию MAIN и AUX.');
    if (
      !window.confirm(
        `Будет заменён только Reality target на MAIN: ${target}:443. Клиентский SNI, UUID, ключи, shortId и ссылка подключения останутся прежними — клиентам обновлять конфиг не нужно. Продолжить?`,
      )
    )
      return;
    setBusy(true);
    try {
      const result = await window.cascade.deploy.applyCoverTarget(target);
      await refresh();
      notify(
        'success',
        `Cover target на MAIN: ${result.previousTarget || 'не задан'} → ${result.target}. Клиентский SNI ${result.sni} и ссылка не изменены.`,
      );
    } catch (error) {
      notify('error', errorText(error));
    } finally {
      setBusy(false);
    }
  }

  async function refreshCoverAuto() {
    setBusy(true);
    try {
      await applyCoverAutoUpdate(await window.cascade.deploy.coverAutoStatus().catch(() => null));
    } finally {
      setBusy(false);
    }
  }

  async function backupImported() {
    resetProfileView();
    await refresh();
  }

  async function installCoverAuto(intervalSec: number, autoFailoverAux?: boolean) {
    setBusy(true);
    try {
      const status = await window.cascade.deploy.coverAutoInstall(intervalSec, autoFailoverAux);
      setCoverAutoStatus(status);
      const latestSettings = await window.cascade.app.getSettings().catch(() => settings);
      const next = {
        ...latestSettings,
        monitorIntervalSec: intervalSec,
        serverSideCoverAuto: true,
        autoCoverTarget: false,
      };
      await window.cascade.app.saveSettings(next);
      setSettings(next);
      await refresh();
      notify(
        'success',
        `Агент авто-замены установлен на все активные MAIN. Интервал ${intervalSec} с, приложение может быть закрыто.`,
      );
    } catch (error) {
      notify('error', errorText(error));
    } finally {
      setBusy(false);
    }
  }

  async function uninstallCoverAuto() {
    setBusy(true);
    try {
      const status = await window.cascade.deploy.coverAutoUninstall();
      setCoverAutoStatus(status);
      const next = { ...settings, serverSideCoverAuto: false };
      await window.cascade.app.saveSettings(next);
      setSettings(next);
      notify('success', 'Агент авто-замены удалён с MAIN.');
    } catch (error) {
      notify('error', errorText(error));
    } finally {
      setBusy(false);
    }
  }

  async function testCoverSwitch() {
    if (
      !window.confirm(
        'Тестовая замена сменит Reality target на MAIN на первый доступный домен из сохранённого списка и сразу выполнит E2E-проверку. Клиентский SNI, ключи и ссылки не изменятся. Продолжить?',
      )
    )
      return;
    setBusy(true);
    try {
      const result = await window.cascade.deploy.coverAutoTestSwitch();
      await applyCoverAutoUpdate(await window.cascade.deploy.coverAutoStatus().catch(() => null));
      await refresh();
      notify(
        result.e2e?.ok ? 'success' : 'warning',
        `Тестовая замена: ${result.previousTarget || '—'} → ${result.target}. ${result.e2e ? `E2E: ${result.e2e.detail}` : 'E2E-проверка не выполнялась.'}`,
      );
    } catch (error) {
      notify('error', errorText(error));
    } finally {
      setBusy(false);
    }
  }

  async function rollbackCoverTarget() {
    if (
      !window.confirm(
        'Откат вернёт исходный Reality target (clientSni). Если он недоступен, VPN-соединение прервётся до следующей авто-замены. Продолжить?',
      )
    )
      return;
    setBusy(true);
    try {
      const result = await window.cascade.deploy.coverAutoRollback();
      await applyCoverAutoUpdate(await window.cascade.deploy.coverAutoStatus().catch(() => null));
      await refresh();
      notify(
        'warning',
        `Откат: ${result.previousTarget || '—'} → ${result.target}. ${result.e2e ? `E2E: ${result.e2e.detail}` : ''}`,
      );
    } catch (error) {
      notify('error', errorText(error));
    } finally {
      setBusy(false);
    }
  }

  async function runSniProbe(serverId: string, sni: string): Promise<SniProbeResult | null> {
    setBusy(true);
    try {
      return await window.cascade.deploy.probeSni(serverId, sni);
    } catch (error) {
      notify('error', errorText(error));
      return null;
    } finally {
      setBusy(false);
    }
  }

  async function applySni(target: SniTarget, sni: string) {
    if (!cascade) return notify('warning', 'Сначала сохраните конфигурацию MAIN и AUX.');
    const deployed =
      target === 'client' ? mainDeployState?.status === 'ready' : auxDeployState?.status === 'ready';
    const label = target === 'client' ? 'клиентский вход MAIN' : 'соединение MAIN → AUX';
    const warning = deployed
      ? `Будет обновлена рабочая конфигурация: ${label}. При обновлении соединения MAIN → AUX возможен короткий перерыв. Приложение сохранит резервную копию и попытается выполнить автоматический откат при ошибке.`
      : `SNI ${label} будет сохранён в настройках и использован при последующем развёртывании. Серверы пока не изменяются.`;
    if (!window.confirm(`${warning}\n\nНовое значение: ${sni}\n\nПродолжить?`)) return;
    setBusy(true);
    try {
      const updated = await window.cascade.deploy.applySni(target, sni);
      setCascade(updated);
      const info = await window.cascade.deploy.info();
      setDeployInfo(info);
      const updatedAux = await window.cascade.deploy.auxInfo();
      const updatedMain = await window.cascade.deploy.mainInfo();
      setAuxDeployState(updatedAux);
      setMainDeployState(updatedMain);
      notify('success', `SNI ${label} сохранён${deployed ? ' и применён' : ''}: ${sni}.`);
      await refresh();
    } catch (error) {
      notify('error', errorText(error));
    } finally {
      setBusy(false);
    }
  }

  async function saveCascade(nextSettings: CascadeSettings, mainId: string, auxId: string) {
    setBusy(true);
    try {
      const settingsToSave = {
        ...nextSettings,
        panelPort: nextSettings.panelPort || 20000 + Math.floor(Math.random() * 40001),
      };
      const saved = await window.cascade.cascades.save(settingsToSave, mainId, auxId);
      setCascade(saved);
      notify('success', 'Настройки каскада сохранены.');
      return saved;
    } catch (error) {
      notify('error', errorText(error));
      return null;
    } finally {
      setBusy(false);
    }
  }

  const sidebar = (
    <Box sx={{ width: '100%', display: 'flex', flexDirection: 'column', height: '100%', overflow: 'hidden' }}>
      <Stack direction="row" spacing={1.5} sx={{ alignItems: 'center', px: 2.5, py: 2.5 }}>
        <Box
          sx={{
            width: 40,
            height: 40,
            borderRadius: 1.5,
            display: 'grid',
            placeItems: 'center',
            bgcolor: 'primary.main',
            color: 'primary.contrastText',
          }}
        >
          <Network size={22} />
        </Box>
        <Box>
          <Typography variant="subtitle1" sx={{ fontWeight: 700, lineHeight: 1.1 }}>
            Cascade{' '}
            <Box component="span" sx={{ color: 'primary.main' }}>
              VPN
            </Box>
          </Typography>
          <Typography variant="caption" color="text.secondary" sx={{ letterSpacing: 2 }}>
            MANAGER
          </Typography>
        </Box>
      </Stack>
      <Divider />
      <Box sx={{ px: 2, py: 2 }}>
        <Typography variant="caption" color="text.secondary" sx={{ px: 1, letterSpacing: 1 }}>
          РАБОЧЕЕ ПРОСТРАНСТВО
        </Typography>
        <ListItemButton
          onClick={() => {
            setRenamingProfile(null);
            setNewProfileName('');
            setShowProfileModal(true);
          }}
          sx={{ mt: 1, borderRadius: 1.5, border: 1, borderColor: 'divider' }}
        >
          <ListItemIcon sx={{ minWidth: 34 }}>
            <GitBranch size={18} />
          </ListItemIcon>
          <ListItemText
            primary={profile?.name ?? 'Каскад не выбран'}
            secondary="Активный профиль"
            slotProps={{
              primary: { variant: 'body2', noWrap: true, sx: { fontWeight: 600 } },
              secondary: { variant: 'caption', noWrap: true },
            }}
          />
          <ChevronDown size={16} />
        </ListItemButton>
      </Box>
      <List sx={{ px: 1.5, flex: 1 }} dense>
        {navItems.map((item) => {
          const Icon = item.icon;
          return (
            <ListItemButton
              key={item.id}
              selected={page === item.id}
              onClick={() => {
                setPage(item.id);
                if (isMobile) setMobileOpen(false);
              }}
              sx={{ borderRadius: 1.5, mb: 0.25 }}
            >
              <ListItemIcon sx={{ minWidth: 38 }}>
                <Icon size={18} />
              </ListItemIcon>
              <ListItemText primary={item.label} slotProps={{ primary: { variant: 'body2' } }} />
              {item.id === 'servers' && servers.length > 0 && (
                <Typography variant="caption" color="text.secondary">
                  {servers.length}
                </Typography>
              )}
            </ListItemButton>
          );
        })}
      </List>
      <Divider />
      <Box sx={{ p: 2 }}>
        <Paper variant="outlined" sx={{ p: 1.5, display: 'flex', alignItems: 'center', gap: 1.5 }}>
          <Box
            sx={{
              width: 10,
              height: 10,
              borderRadius: '50%',
              bgcolor: readyCount >= 2 ? 'success.main' : 'warning.main',
            }}
          />
          <Box>
            <Typography variant="body2" sx={{ fontWeight: 600 }}>
              {readyCount} из {Math.min(2, servers.length || 2)} готовы
            </Typography>
            <Typography variant="caption" color="text.secondary">
              Состояние инфраструктуры
            </Typography>
          </Box>
        </Paper>
        <Stack direction="row" spacing={1} sx={{ justifyContent: 'center', mt: 1.5 }}>
          <Typography variant="caption" color="text.secondary">
            v{version}
          </Typography>
          <Typography variant="caption" color="text.secondary">
            ·
          </Typography>
          <Typography variant="caption" color="text.secondary">
            Локальное управление
          </Typography>
        </Stack>
      </Box>
    </Box>
  );

  return (
    <Box sx={{ display: 'flex', minHeight: '100vh', bgcolor: 'background.default' }}>
      <Drawer
        variant={isMobile ? 'temporary' : 'permanent'}
        open={isMobile ? mobileOpen : true}
        onClose={() => setMobileOpen(false)}
        ModalProps={{ keepMounted: true }}
        sx={{
          '& .MuiDrawer-paper': {
            width: drawerWidth,
            boxSizing: 'border-box',
            overflow: 'hidden',
            bgcolor: 'background.paper',
            borderRight: 1,
            borderColor: 'divider',
          },
        }}
      >
        {sidebar}
      </Drawer>

      <Box
        sx={{
          flex: 1,
          minWidth: 0,
          display: 'flex',
          flexDirection: 'column',
          ml: { md: `${drawerWidth}px` },
        }}
      >
        <AppBar
          position="fixed"
          color="inherit"
          elevation={0}
          sx={{
            width: { md: `calc(100% - ${drawerWidth}px)` },
            ml: { md: `${drawerWidth}px` },
            borderBottom: 1,
            borderColor: 'divider',
            bgcolor: 'background.paper',
          }}
        >
          <Toolbar sx={{ gap: 1.5 }}>
            {isMobile && (
              <IconButton edge="start" onClick={() => setMobileOpen(true)}>
                <Menu size={20} />
              </IconButton>
            )}
            <Stack direction="row" spacing={1} sx={{ alignItems: 'center', flex: 1, minWidth: 0 }}>
              <Typography variant="body2" color="text.secondary" noWrap>
                Рабочее пространство
              </Typography>
              <ArrowRight size={14} />
              <Typography variant="body2" sx={{ fontWeight: 600 }} noWrap>
                {title}
              </Typography>
            </Stack>
            <Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}>
              <Typography
                variant="body2"
                color="text.secondary"
                sx={{ display: { xs: 'none', sm: 'block' }, fontVariantNumeric: 'tabular-nums' }}
              >
                {currentTime.toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit' })}
              </Typography>
              <Tooltip title="Каскады">
                <IconButton
                  size="small"
                  aria-label="Каскады"
                  onClick={() => {
                    setRenamingProfile(null);
                    setNewProfileName('');
                    setShowProfileModal(true);
                  }}
                >
                  <GitBranch size={18} />
                </IconButton>
              </Tooltip>
              <Tooltip title="Переключить тему">
                <IconButton
                  size="small"
                  aria-label="Переключить тему"
                  onClick={() => {
                    const next = {
                      ...settings,
                      theme: settings.theme === 'dark' ? 'light' : 'dark',
                    } as AppSettings;
                    setSettings(next);
                    void window.cascade.app.saveSettings(next);
                  }}
                >
                  {settings.theme === 'dark' ? <Sun size={18} /> : <Moon size={18} />}
                </IconButton>
              </Tooltip>
              <Avatar sx={{ width: 32, height: 32, bgcolor: 'primary.main', fontSize: 12 }}>CV</Avatar>
            </Stack>
          </Toolbar>
        </AppBar>

        <Box component="main" sx={{ flex: 1, minWidth: 0 }}>
          <Toolbar />
          <Box sx={{ p: { xs: 2, md: 4 }, maxWidth: 1500, mx: 'auto' }}>
            {!cryptoAvailable && (
              <Notice severity="warning" sx={{ mb: 2 }}>
                Шифрование ОС недоступно. Пароли хранятся только в памяти до закрытия приложения.
              </Notice>
            )}
            {notice && (
              <Notice severity="success" sx={{ mb: 2 }} onClose={() => setNotice(null)}>
                {notice}
              </Notice>
            )}

            {page === 'dashboard' && (
              <DashboardPage
                profileCount={profiles.length}
                servers={servers}
                mainServer={mainServer}
                auxServer={auxServer}
                cascade={cascade}
                linkCheck={linkCheck}
                auxDeployState={auxDeployState}
                mainDeployState={mainDeployState}
                stage3DeployState={stage3DeployState}
                deployInfo={deployInfo}
                onAdd={() => {
                  setServerDraft(initialDraft);
                  setHostInspection(null);
                  setShowServerModal(true);
                }}
                onCheck={checkConnectivity}
                onNewCascade={requestNewCascade}
                onOpenServers={() => setPage('servers')}
                busy={busy || monitoring}
              />
            )}
            {page === 'servers' && (
              <ServersPage
                servers={servers}
                canReplaceMain={Boolean(
                  cascade &&
                  servers.some(
                    (server) =>
                      server.role === 'main' &&
                      server.id !== cascade.mainServerId &&
                      server.hostKeyFingerprint,
                  ),
                )}
                onReplaceMain={() => {
                  setReplaceMainId('');
                  setShowReplaceMain(true);
                }}
                canReplaceAux={Boolean(
                  cascade &&
                  servers.some(
                    (server) =>
                      (server.role === 'aux' || server.role === 'aux-standby' || server.role === 'retired') &&
                      server.id !== cascade.auxServerId &&
                      server.hostKeyFingerprint,
                  ),
                )}
                onReplaceAux={() => {
                  setReplaceAuxId('');
                  setAuxPrecheck(null);
                  setShowReplaceAux(true);
                }}
                canDeployParallel={Boolean(
                  cascade &&
                  cascade.status === 'ready' &&
                  mainServer?.role === 'main' &&
                  auxServer?.status === 'ready',
                )}
                onDeployParallel={(server) => {
                  setParallelMainServer(server);
                }}
                onSyncParallel={(server) => void syncParallelMain(server)}
                onAdd={() => {
                  setServerDraft(initialDraft);
                  setHostInspection(null);
                  setShowServerModal(true);
                }}
                onTest={checkServer}
                onPreflight={openPreflight}
                onRemove={removeServer}
                onEditDomain={(server) => setPublicHostEditor({ server, value: server.publicHost ?? '' })}
                onResetBreaker={async (id) => {
                  setBusy(true);
                  try {
                    await window.cascade.servers.resetCircuitBreaker(id);
                    notify('success', 'Блокировка и счётчик SSH-соединений сброшены. Повторите операцию.');
                  } finally {
                    setBusy(false);
                  }
                }}
                busy={busy}
              />
            )}
            {page === 'wizard' && (
              <WizardPage
                key={profile?.id ?? 'no-profile'}
                profileName={profile?.name}
                servers={servers}
                cascade={cascade}
                onSave={saveCascade}
                onPreflight={openPreflight}
                onAdd={() => {
                  setServerDraft(initialDraft);
                  setHostInspection(null);
                  setShowServerModal(true);
                }}
                onHarden={openHardening}
                onDeployAux={startAuxDeploy}
                auxDeployState={auxDeployState}
                onDeployMain={startMainDeploy}
                mainDeployState={mainDeployState}
                stage3DeployState={stage3DeployState}
                onDeployStage3={startStage3Deploy}
                deployInfo={deployInfo}
                deployProgress={deployProgress}
                onProbeSni={runSniProbe}
                onApplySni={applySni}
                onApplyCoverTarget={applyCoverTarget}
                onRefreshCascade={refresh}
                busy={busy}
              />
            )}
            {page === 'routing' && (
              <RoutingPage
                key={profile?.id ?? 'no-profile'}
                cascade={cascade}
                servers={servers}
                onSave={saveCascade}
              />
            )}
            {page === 'monitor' && (
              <MonitorPage
                check={linkCheck}
                servers={servers}
                health={serverHealth}
                resources={serverMetrics}
                resourcesLoading={metricsLoading}
                coverAuto={coverAutoStatus}
                linkSpeed={linkSpeed}
                linkSpeedLoading={linkSpeedLoading}
                vpnEvents={vpnEvents}
                onCheck={checkConnectivity}
                onHealthCheck={checkServerHealth}
                onRefreshResources={() => void refreshServerMetrics()}
                onRefreshLinkSpeed={() => void refreshLinkSpeed()}
                onRefreshCoverAuto={refreshCoverAuto}
                busy={busy}
              />
            )}
            {page === 'clients' && (
              <ClientsPage cascade={cascade} servers={servers} mainServer={mainServer} deployInfo={deployInfo} />
            )}
            {page === 'security' && (
              <SecurityPage
                servers={servers}
                onPreflight={openPreflight}
                onHarden={openHardening}
                onTest={checkServer}
                busy={busy}
              />
            )}
            {page === 'logs' && (
              <LogsPage
                events={events}
                onClear={async () => {
                  await window.cascade.events.clear();
                  await refresh();
                }}
              />
            )}
            {page === 'settings' && (
              <SettingsPage
                settings={settings}
                coverAuto={coverAutoStatus}
                onInstallCoverAuto={installCoverAuto}
                onUninstallCoverAuto={uninstallCoverAuto}
                onTestCoverSwitch={testCoverSwitch}
                onRollbackCoverTarget={rollbackCoverTarget}
                onRefresh={refresh}
                onBackupImported={backupImported}
                onSave={async (next) => {
                  await window.cascade.app.saveSettings(next);
                  setSettings(next);
                  notify('success', 'Настройки сохранены.');
                }}
              />
            )}
          </Box>
        </Box>
      </Box>

      {showServerModal && (
        <Modal
          title={hostInspection ? 'Проверка SSH host key' : 'Добавить сервер'}
          subtitle={
            hostInspection
              ? 'Сверьте отпечаток с консолью провайдера перед подтверждением.'
              : 'Учётные данные будут сохранены в защищённом хранилище.'
          }
          onClose={() => {
            setShowServerModal(false);
            setHostInspection(null);
            setPendingServerId(null);
          }}
        >
          {!hostInspection ? (
            <Box component="form" onSubmit={handleSaveServer}>
              <Stack spacing={2}>
                <Field
                  label="Название сервера"
                  required
                  placeholder="Например, MAIN · Москва"
                  value={serverDraft.label}
                  onChange={(e) => setServerDraft({ ...serverDraft, label: e.target.value })}
                />
                <SelectField
                  label="Роль"
                  value={serverDraft.role}
                  onChange={(e) =>
                    setServerDraft({ ...serverDraft, role: e.target.value as ServerDraft['role'] })
                  }
                >
                  <option value="main">MAIN — главный</option>
                  <option value="main-parallel">MAIN — параллельный (общий AUX)</option>
                  <option value="aux">AUX — выходной</option>
                  <option value="aux-standby">Резервный AUX</option>
                </SelectField>
                {serverDraft.role === 'main-parallel' && (
                  <Notice severity="info">
                    Сервер станет вторым активным MAIN и будет использовать те же клиентские ключи, UUID, shortId и
                    общий AUX. После подтверждения SSH host key нажмите «Подключить к AUX» на странице «Серверы».
                  </Notice>
                )}
                <Field
                  label="IP-адрес или домен для SSH"
                  required
                  placeholder="203.0.113.10"
                  value={serverDraft.host}
                  onChange={(e) => setServerDraft({ ...serverDraft, host: e.target.value })}
                />
                <Field
                  label="Публичный домен для клиентов (необязательно)"
                  placeholder="vpn.example.com"
                  value={serverDraft.publicHost ?? ''}
                  onChange={(e) => setServerDraft({ ...serverDraft, publicHost: e.target.value })}
                />
                <Notice severity="info">
                  Домен будет использован в VLESS-ссылках и QR вместо IP. При смене IP сервера достаточно
                  обновить DNS-запись — клиентские ключи менять не нужно.
                </Notice>
                <Stack direction="row" spacing={2}>
                  <Field
                    label="SSH-порт"
                    type="number"
                    value={serverDraft.sshPort}
                    onChange={(e) => setServerDraft({ ...serverDraft, sshPort: Number(e.target.value) })}
                    slotProps={{ htmlInput: { min: 1, max: 65535 } }}
                  />
                  <Field
                    label="Пользователь"
                    required
                    value={serverDraft.sshUser}
                    onChange={(e) => setServerDraft({ ...serverDraft, sshUser: e.target.value })}
                  />
                </Stack>
                <Field
                  label="Пароль SSH"
                  required
                  type="password"
                  autoComplete="new-password"
                  value={serverDraft.password}
                  onChange={(e) => setServerDraft({ ...serverDraft, password: e.target.value })}
                />
                <Notice severity="info">
                  Пароль не передаётся третьим сторонам и не попадает в логи приложения.
                </Notice>
                <Stack direction="row" spacing={1} sx={{ justifyContent: 'flex-end' }}>
                  <Button variant="outlined" onClick={() => setShowServerModal(false)}>
                    Отмена
                  </Button>
                  <ActionButton
                    variant="contained"
                    type="submit"
                    action="server-save"
                    startIcon={<ArrowRight size={16} />}
                  >
                    Получить отпечаток
                  </ActionButton>
                </Stack>
              </Stack>
            </Box>
          ) : (
            <Stack spacing={2}>
              <Paper variant="outlined" sx={{ p: 2 }}>
                <Typography variant="subtitle1" sx={{ fontWeight: 700 }}>
                  Первое подключение к серверу
                </Typography>
                <Typography variant="body2" color="text.secondary">
                  {hostInspection.note}
                </Typography>
              </Paper>
              <Paper variant="outlined" sx={{ p: 2 }}>
                <Typography variant="caption" color="text.secondary">
                  SHA-256 host key
                </Typography>
                <Typography variant="body2" sx={{ fontFamily: 'monospace', overflowWrap: 'anywhere', my: 1 }}>
                  {hostInspection.fingerprint}
                </Typography>
                <Button
                  variant="outlined"
                  size="small"
                  startIcon={<Copy size={14} />}
                  onClick={() => void navigator.clipboard.writeText(hostInspection.fingerprint)}
                >
                  Копировать
                </Button>
              </Paper>
              <Notice severity="warning">
                Не подтверждайте ключ, если отпечаток не совпадает с данными провайдера.
              </Notice>
              <Stack direction="row" spacing={1} sx={{ justifyContent: 'flex-end' }}>
                <Button variant="outlined" onClick={() => setShowServerModal(false)}>
                  Отмена
                </Button>
                <ActionButton
                  variant="contained"
                  action="host-key"
                  startIcon={<ShieldCheck size={16} />}
                  onClick={() => void confirmHostKey()}
                >
                  Доверять этому ключу
                </ActionButton>
              </Stack>
            </Stack>
          )}
        </Modal>
      )}

      {publicHostEditor && (
        <Modal
          title="Публичный домен сервера"
          subtitle="Домен используется в клиентских VLESS-ссылках вместо IP. DNS-запись должна указывать на этот сервер."
          onClose={() => setPublicHostEditor(null)}
        >
          <Stack spacing={2}>
            <Field
              label="Доменное имя"
              autoFocus
              placeholder="vpn.example.com"
              value={publicHostEditor.value}
              onChange={(e) => setPublicHostEditor({ ...publicHostEditor, value: e.target.value })}
              slotProps={{ htmlInput: { autoCapitalize: 'none', autoCorrect: 'off', spellCheck: false } }}
            />
            <Notice severity="info">
              Пустое значение — в ссылках останется IP. После сохранения все ссылки и QR в приложении будут
              пересозданы с доменом; ключи не меняются.
            </Notice>
            <Stack direction="row" spacing={1} sx={{ justifyContent: 'flex-end' }}>
              <Button variant="outlined" onClick={() => setPublicHostEditor(null)}>
                Отмена
              </Button>
              <ActionButton
                variant="contained"
                action="public-host"
                startIcon={<Save size={15} />}
                onClick={() => void savePublicHost()}
              >
                Сохранить домен
              </ActionButton>
            </Stack>
          </Stack>
        </Modal>
      )}

      {parallelMainServer && (
        <Modal
          title="Подключить параллельный MAIN"
          subtitle="Второй активный MAIN будет работать параллельно с основным через тот же AUX."
          onClose={() => setParallelMainServer(null)}
        >
          <Stack spacing={2}>
            <Paper variant="outlined" sx={{ p: 2 }}>
              <Typography variant="subtitle1" sx={{ fontWeight: 700 }}>
                {parallelMainServer.label}
              </Typography>
              <Typography variant="body2" color="text.secondary">
                {parallelMainServer.host}
                {parallelMainServer.publicHost ? ` · клиентам: ${parallelMainServer.publicHost}` : ''}
              </Typography>
            </Paper>
            <Notice severity="info">
              Клиентские ключи, UUID, Reality-ключи, shortId, SNI и AUX сохраняются. Новый MAIN получит собственные
              учётные данные панели 3x-ui. Firewall AUX разрешит VPN-порт с IP обоих MAIN. Клиентские ссылки продолжат
              работать через оба MAIN, если используют общий домен с двумя A-записями; иначе можно использовать две
              ссылки с одинаковыми ключами.
            </Notice>
            {settings.serverSideCoverAuto && (
              <Notice severity="warning">
                Серверный агент уже установлен. Чтобы подключить новый MAIN к общему агенту, сначала удалите агент в
                разделе «Настройки», подключите параллельный MAIN и установите агент заново — обновлённый агент
                установится на все активные MAIN и будет синхронизировать SNI между ними.
              </Notice>
            )}
            <Notice severity="info">
              Новый MAIN пройдёт Preflight, харденинг, установку 3x-ui и Xray, после чего будут проверены firewall AUX
              и сквозной клиентский E2E через общий AUX.
            </Notice>
            <Stack direction="row" spacing={1} sx={{ justifyContent: 'flex-end' }}>
              <Button variant="outlined" onClick={() => setParallelMainServer(null)}>
                Отмена
              </Button>
              <ActionButton
                variant="contained"
                action="parallel-main-connect"
                startIcon={<ArrowRight size={16} />}
                onClick={() => void connectParallelMain()}
                disabled={busy || settings.serverSideCoverAuto}
              >
                Подключить и развернуть
              </ActionButton>
            </Stack>
          </Stack>
        </Modal>
      )}

      {showReplaceMain && (
        <Modal
          title="Заменить MAIN"
          subtitle="Клиентские ключи и AUX сохраняются; старый MAIN выводится из каскада."
          onClose={() => setShowReplaceMain(false)}
        >
          <Stack spacing={2}>
            <SelectField
              label="Новый MAIN"
              value={replaceMainId}
              onChange={(e) => setReplaceMainId(e.target.value)}
            >
              <option value="">Выберите сервер с ролью MAIN</option>
              {servers
                .filter(
                  (server) =>
                    server.role === 'main' &&
                    server.id !== cascade?.mainServerId &&
                    server.hostKeyFingerprint,
                )
                .map((server) => (
                  <option key={server.id} value={server.id}>
                    {server.label} — {server.host}
                    {server.publicHost ? ` (${server.publicHost})` : ''}
                  </option>
                ))}
            </SelectField>
            <Notice severity="warning">
              Firewall AUX будет разрешать VPN-порт только с адреса нового MAIN; старый MAIN станет retired.
              Клиентские UUID, ключи и shortId не меняются.
            </Notice>
            <ToggleRow
              title="Выполнить харденинг нового MAIN"
              checked={replaceMainHardening}
              onChange={setReplaceMainHardening}
            />
            <Stack direction="row" spacing={1} sx={{ justifyContent: 'flex-end' }}>
              <Button variant="outlined" onClick={() => setShowReplaceMain(false)}>
                Отмена
              </Button>
              <ActionButton
                variant="contained"
                action="replace-main"
                startIcon={<ArrowRight size={16} />}
                onClick={() => void replaceMain()}
                disabled={!replaceMainId}
              >
                Заменить и развернуть
              </ActionButton>
            </Stack>
          </Stack>
        </Modal>
      )}

      {showReplaceAux && (
        <Modal
          title="Заменить AUX"
          subtitle="Клиентские ключи, UUID, shortId и MAIN сохраняются; старый AUX выводится из каскада, а ранее выведенный сервер можно вернуть в AUX."
          onClose={() => {
            setShowReplaceAux(false);
            setAuxPrecheck(null);
          }}
        >
          <Stack spacing={2}>
            <SelectField
              label="Новый AUX"
              value={replaceAuxId}
              onChange={(e) => {
                setReplaceAuxId(e.target.value);
                setAuxPrecheck(null);
              }}
            >
              <option value="">Выберите сервер с ролью AUX, «Резервный AUX» или «Выведен»</option>
              {servers
                .filter(
                  (server) =>
                    (server.role === 'aux' || server.role === 'aux-standby' || server.role === 'retired') &&
                    server.id !== cascade?.auxServerId &&
                    server.hostKeyFingerprint,
                )
                .map((server) => (
                  <option key={server.id} value={server.id}>
                    {server.label} — {server.host}
                    {server.role === 'retired' ? ' · Выведен, вернуть в AUX' : ''}
                  </option>
                ))}
            </SelectField>
            <Notice severity="warning">
              Новый AUX пройдёт Stage 1 (Preflight, харденинг, Xray и firewall только для IP MAIN).
              После Stage 1 и до переключения MAIN приложение проверит реальный проход данных MAIN → новый AUX.
              Затем MAIN переключит outbound aux на новый адрес и выполнит сквозную проверку E2E. Старый AUX
              станет retired. Если выбран выведенный сервер, он будет возвращён в роль AUX и снова пройдёт Stage 1.
              Клиентские ссылки и ключи не меняются.
            </Notice>
            {auxPrecheck && (
              <>
                <Notice severity={auxPrecheck.ok ? 'success' : 'error'}>{auxPrecheck.message}</Notice>
                <Stack spacing={0} divider={<Divider />} sx={{ maxHeight: 300, overflowY: 'auto', pr: 0.5 }}>
                  {auxPrecheck.checks.map((check) => (
                    <Stack key={check.key} direction="row" spacing={1.5} sx={{ alignItems: 'flex-start', py: 1 }}>
                      <Box
                        sx={{
                          color:
                            check.ok === true
                              ? 'success.main'
                              : check.ok === 'warning'
                                ? 'warning.main'
                                : 'error.main',
                          display: 'flex',
                          pt: 0.25,
                        }}
                      >
                        {check.ok === true ? <CheckCircle2 size={17} /> : <AlertTriangle size={17} />}
                      </Box>
                      <Box sx={{ flex: 1, minWidth: 0 }}>
                        <Typography variant="body2" sx={{ fontWeight: 600 }}>
                          {check.label}
                        </Typography>
                        {check.detail && (
                          <Typography variant="caption" color="text.secondary" sx={{ display: 'block' }}>
                            {check.detail}
                          </Typography>
                        )}
                      </Box>
                      <Typography
                        variant="caption"
                        color="text.secondary"
                        sx={{ textAlign: 'right', maxWidth: '45%' }}
                      >
                        {check.value}
                      </Typography>
                    </Stack>
                  ))}
                </Stack>
              </>
            )}
            <Stack direction="row" spacing={1} sx={{ justifyContent: 'space-between', flexWrap: 'wrap', gap: 1 }}>
              <ActionButton
                variant="outlined"
                action="precheck-aux"
                startIcon={<ShieldCheck size={16} />}
                onClick={() => void precheckAuxCandidate()}
                disabled={!replaceAuxId}
              >
                Проверить новый AUX
              </ActionButton>
              <Stack direction="row" spacing={1}>
                <Button
                  variant="outlined"
                  onClick={() => {
                    setShowReplaceAux(false);
                    setAuxPrecheck(null);
                  }}
                >
                  Отмена
                </Button>
                <ActionButton
                  variant="contained"
                  action="replace-aux"
                  startIcon={<ArrowRight size={16} />}
                  onClick={() => void replaceAux()}
                  disabled={!replaceAuxId}
                >
                  Заменить и развернуть
                </ActionButton>
              </Stack>
            </Stack>
          </Stack>
        </Modal>
      )}

      {showPreflight && preflight && (
        <Modal
          title="Проверка сервера · Preflight"
          subtitle="Проверка параметров; изменить сервер можно только отдельным подтверждённым действием."
          onClose={() => setShowPreflight(false)}
        >
          <Stack spacing={2}>
            <Stack direction="row" spacing={1} sx={{ alignItems: 'center', justifyContent: 'space-between' }}>
              <Notice severity={preflight.ok ? 'success' : 'warning'} sx={{ flex: 1 }}>
                {preflight.ok ? 'Можно продолжать' : 'Есть блокирующие условия'}
              </Notice>
              <Typography variant="caption" color="text.secondary">
                {preflight.osName ?? preflight.osId} {preflight.osVersion} · {preflight.arch}
              </Typography>
            </Stack>
            <Stack spacing={0} divider={<Divider />}>
              {preflight.checks.map((check) => (
                <Stack key={check.key} direction="row" spacing={1.5} sx={{ alignItems: 'center', py: 1 }}>
                  <Box
                    sx={{
                      color:
                        check.ok === true
                          ? 'success.main'
                          : check.ok === 'warning'
                            ? 'warning.main'
                            : 'error.main',
                      display: 'flex',
                    }}
                  >
                    {check.ok === true ? <CheckCircle2 size={17} /> : <AlertTriangle size={17} />}
                  </Box>
                  <Box sx={{ flex: 1, minWidth: 0 }}>
                    <Typography variant="body2" sx={{ fontWeight: 600 }}>
                      {check.label}
                    </Typography>
                    {check.detail && (
                      <Typography variant="caption" color="text.secondary">
                        {check.detail}
                      </Typography>
                    )}
                  </Box>
                  <Typography variant="body2" color="text.secondary">
                    {check.value}
                  </Typography>
                </Stack>
              ))}
            </Stack>
            {(preflight.swapMb ?? 0) < 512 && (
              <Notice
                severity="warning"
                action={
                  <ActionButton
                    variant="outlined"
                    size="small"
                    sx={{ whiteSpace: 'nowrap' }}
                    action="swap"
                    onClick={() => void configureSwap()}
                  >
                    Настроить SWAP
                  </ActionButton>
                }
              >
                Рекомендуется добавить SWAP 1 GiB. Программа создаст файл подкачки и включит его
                автоматически.
              </Notice>
            )}
            <Stack direction="row" sx={{ justifyContent: 'flex-end' }}>
              <Button variant="contained" onClick={() => setShowPreflight(false)}>
                Закрыть
              </Button>
            </Stack>
          </Stack>
        </Modal>
      )}

      {showHardening && hardeningPreview && (
        <Modal
          title="Базовый харденинг"
          subtitle="Применяется последовательно. Сначала AUX, затем MAIN — без одновременной перезагрузки."
          onClose={() => setShowHardening(false)}
        >
          <Stack spacing={2}>
            <Notice severity="success">
              SSH-пароль останется включён. Приложение не отключает PasswordAuthentication и PermitRootLogin,
              не меняет SSH-порт и не удаляет сохранённый пароль.
            </Notice>
            <Stack spacing={1}>
              <PreviewLine title="SSH" description={hardeningPreview.ssh} />
              <PreviewLine title="Fail2ban" description={hardeningPreview.fail2ban} />
              <PreviewLine title="Firewall" description={hardeningPreview.firewall} />
              <PreviewLine title="Sysctl и BBR" description={hardeningPreview.sysctl} />
            </Stack>
            <Notice severity="warning">
              Команда выполнит полное обновление Ubuntu и включит UFW. Проверьте, что SSH-доступ и консоль
              провайдера доступны.
            </Notice>
            <Stack direction="row" spacing={1} sx={{ justifyContent: 'flex-end' }}>
              <Button variant="outlined" onClick={() => setShowHardening(false)}>
                Отмена
              </Button>
              <Button
                variant="contained"
                color="error"
                startIcon={<ShieldAlert size={16} />}
                onClick={() => {
                  setShowHardening(false);
                  setShowSecurityConfirm(true);
                }}
              >
                Продолжить
              </Button>
            </Stack>
          </Stack>
        </Modal>
      )}

      {showSecurityConfirm && (
        <Modal
          title="Подтвердить изменения на VPS"
          subtitle="Операция изменит firewall и системные настройки."
          onClose={() => setShowSecurityConfirm(false)}
        >
          <Stack spacing={2}>
            <Notice severity="warning">
              Будут установлены обновления Ubuntu, ufw, fail2ban и unattended-upgrades. Включится политика
              «запретить входящие», перед этим приложение откроет фактический SSH-порт. Клиентский порт MAIN
              останется закрытым до Stage 3, а VPN-порт AUX будет принимать соединения только с IP MAIN.
            </Notice>
            <Typography variant="body2">
              <strong>Вход по SSH с паролем останется включённым.</strong> Автоматическая перезагрузка не
              выполняется.
            </Typography>
            <Stack direction="row" spacing={1} sx={{ justifyContent: 'flex-end' }}>
              <Button variant="outlined" onClick={() => setShowSecurityConfirm(false)}>
                Не сейчас
              </Button>
              <ActionButton
                variant="contained"
                color="error"
                action="hardening-apply"
                onClick={() => {
                  setShowSecurityConfirm(false);
                  void applyHardening();
                }}
              >
                Подтверждаю запуск
              </ActionButton>
            </Stack>
          </Stack>
        </Modal>
      )}

      {showProfileModal && (
        <Modal
          title="Каскады"
          subtitle="Каждый каскад хранит свои серверы, параметры и этапы установки."
          onClose={() => setShowProfileModal(false)}
        >
          <Stack spacing={2}>
            <Box
              component="form"
              onSubmit={(event) => {
                event.preventDefault();
                void createProfile();
              }}
            >
              <Stack
                direction={{ xs: 'column', sm: 'row' }}
                spacing={1}
                sx={{ alignItems: { xs: 'stretch', sm: 'flex-end' } }}
              >
                <Field
                  label="Новый каскад"
                  required
                  placeholder="Например, Каскад · Европа"
                  value={newProfileName}
                  onChange={(event) => setNewProfileName(event.target.value)}
                  slotProps={{ htmlInput: { maxLength: 60 } }}
                />
                <ActionButton
                  variant="contained"
                  type="submit"
                  action="profile-create"
                  startIcon={<Plus size={15} />}
                  sx={{ whiteSpace: 'nowrap' }}
                >
                  Создать
                </ActionButton>
              </Stack>
            </Box>
            <Divider />
            <Stack spacing={1}>
              {profiles.map((item) => (
                <Paper key={item.id} variant="outlined" sx={{ p: 1.5 }}>
                  {renamingProfile?.id === item.id ? (
                    <Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}>
                      <TextField
                        size="small"
                        autoFocus
                        value={renameValue}
                        onChange={(event) => setRenameValue(event.target.value)}
                        slotProps={{ htmlInput: { maxLength: 60 } }}
                        sx={{ flex: 1 }}
                      />
                      <ActionButton
                        variant="contained"
                        size="small"
                        action="profile-rename"
                        startIcon={<Save size={14} />}
                        onClick={() => void saveProfileRename()}
                        disabled={!renameValue.trim()}
                      >
                        Сохранить
                      </ActionButton>
                      <Button variant="outlined" size="small" onClick={() => setRenamingProfile(null)}>
                        Отмена
                      </Button>
                    </Stack>
                  ) : (
                    <Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}>
                      <GitBranch size={16} />
                      <Box sx={{ flex: 1, minWidth: 0 }}>
                        <Typography variant="body2" sx={{ fontWeight: 600 }} noWrap>
                          {item.name}
                        </Typography>
                        <Typography variant="caption" color="text.secondary">
                          Создан {fmtDate(item.createdAt)}
                        </Typography>
                      </Box>
                      {item.active && <StatusChip tone="green" label="Активен" />}
                      <ActionButton
                        variant="outlined"
                        size="small"
                        action={`profile-switch-${item.id}`}
                        onClick={() => void switchProfile(item.id)}
                        disabled={item.active}
                      >
                        Переключиться
                      </ActionButton>
                      <Tooltip title="Переименовать">
                        <IconButton
                          size="small"
                          onClick={() => {
                            setRenamingProfile(item);
                            setRenameValue(item.name);
                          }}
                        >
                          <Pencil size={15} />
                        </IconButton>
                      </Tooltip>
                      <ActionButton
                        iconOnly
                        color="error"
                        title="Удалить каскад"
                        action={`profile-remove-${item.id}`}
                        icon={<Trash2 size={15} />}
                        onClick={() => void removeProfile(item.id)}
                        disabled={profiles.length <= 1}
                      />
                    </Stack>
                  )}
                </Paper>
              ))}
            </Stack>
            <Notice severity="info">
              При добавлении MAIN в новом профиле приложение проверит, нет ли на этом сервере ранее
              сохранённого состояния, и предложит объединить его с локальными каскадами.
            </Notice>
          </Stack>
        </Modal>
      )}

      {busy && (
        <Paper
          elevation={6}
          sx={{
            position: 'fixed',
            left: 20,
            bottom: 20,
            zIndex: 1500,
            display: 'flex',
            alignItems: 'center',
            gap: 1.5,
            px: 2,
            py: 1.5,
          }}
        >
          <CircularProgress size={18} />
          <Typography variant="body2">Выполняется операция…</Typography>
        </Paper>
      )}
      <Toaster />
    </Box>
  );
}

function PreviewLine({ title, description }: { title: string; description: string }) {
  return (
    <Paper variant="outlined" sx={{ p: 1.5 }}>
      <Typography variant="body2" sx={{ fontWeight: 700 }}>
        {title}
      </Typography>
      <Typography
        variant="caption"
        color="text.secondary"
        component="div"
        sx={{ fontFamily: 'monospace', whiteSpace: 'pre-wrap' }}
      >
        {description}
      </Typography>
    </Paper>
  );
}
