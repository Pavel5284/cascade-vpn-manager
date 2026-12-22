import React, { useEffect, useState } from 'react';
import {
  Box, Button, Grid, Paper, Stack, Table, TableBody, TableCell, TableContainer, TableHead, TableRow, Typography
} from '@mui/material';
import {
  Copy, ExternalLink, KeyRound, Plus, RefreshCw, Save, ShieldCheck, Trash2
} from 'lucide-react';
import type {
  ClientIpRecord, DeployInfo, ManagedClientDetails, ManagedClientStats, ManagedClientSummary, ServerRecord
} from '@shared/types';
import { useAppStore } from '../store/useAppStore';
import { ActionButton, Field, Modal, Notice, PageHeading, SectionCard, SelectField, StatusChip } from '../ui';
import { errorText, fmtBytes, fmtDate, fmtLogTime } from '../format';

export function ClientsPage({ cascade, servers, mainServer, deployInfo }: { cascade: ReturnType<typeof useAppStore.getState>['cascade']; servers: ServerRecord[]; mainServer?: ServerRecord; deployInfo: DeployInfo | null }) {
  const primaryMain = servers.find((server) => server.role === 'main') ?? mainServer;
  const parallelMains = servers.filter((server) => server.role === 'main-parallel' && server.parallelConnected);
  const activeMains = [primaryMain, ...parallelMains].filter((server): server is ServerRecord => Boolean(server));
  const parallelKey = parallelMains.map((server) => server.id).join(',');
  const [parallelPanelInfo, setParallelPanelInfo] = useState<Record<string, DeployInfo>>({});
  useEffect(() => {
    let cancelled = false;
    if (!parallelKey) {
      setParallelPanelInfo({});
      return;
    }
    void Promise.all(
      parallelKey.split(',').map(async (id) => {
        const info = await window.cascade.deploy.parallelMainInfo(id).catch(() => null);
        return [id, info] as const;
      }),
    ).then((entries) => {
      if (cancelled) return;
      setParallelPanelInfo(
        Object.fromEntries(entries.filter((entry): entry is readonly [string, DeployInfo] => Boolean(entry[1]))),
      );
    });
    return () => { cancelled = true; };
  }, [parallelKey]);
  const [link, setLink] = useState('');
  const [qr, setQr] = useState('');
  const [panelUrl, setPanelUrl] = useState<string | null>(deployInfo?.publicPanelUrl ?? null);
  const [panelCert, setPanelCert] = useState<'letsencrypt-ip' | 'self-signed' | null>(deployInfo?.panelCertificate ?? null);

  async function exposePanel() {
    try {
      const access = await window.cascade.deploy.exposePanel();
      setPanelUrl(access.url); setPanelCert(access.certificate);
      useAppStore.getState().notify('warning', `Прямой HTTPS-доступ к панели открыт: ${access.url}. Откройте TCP ${access.panelPort} в firewall провайдера, иначе доступ извне не будет работать.`);
    } catch (e) { useAppStore.getState().notify('error', errorText(e)); }
    finally { useAppStore.getState().setEvents(await window.cascade.events.list().catch(() => [])); }
  }

  async function exposeParallelPanel(server: ServerRecord) {
    runClientAction(`expose-parallel-${server.id}`, async () => {
      try {
        const access = await window.cascade.deploy.exposePanel(server.id);
        const info = await window.cascade.deploy.parallelMainInfo(server.id).catch(() => null);
        if (info) {
          setParallelPanelInfo((previous) => ({ ...previous, [server.id]: info }));
        }
        useAppStore.getState().notify('warning', `Прямой HTTPS-доступ к панели ${server.label} (${server.host}) открыт: ${access.url}. Откройте TCP ${access.panelPort} в firewall провайдера, иначе доступ извне не будет работать.`);
      } catch (e) {
        useAppStore.getState().notify('error', errorText(e));
      } finally {
        useAppStore.getState().setEvents(await window.cascade.events.list().catch(() => []));
      }
    });
  }

  const [panelClients, setPanelClients] = useState<ManagedClientSummary[]>([]);
  const [panelLoading, setPanelLoading] = useState(false);
  const [clientAction, setClientAction] = useState<string | null>(null);
  function runClientAction(key: string, action: () => Promise<unknown>) {
    setClientAction(key);
    useAppStore.getState().setBusy(true);
    void action().finally(() => {
      setClientAction(null);
      useAppStore.getState().setBusy(false);
    });
  }
  const [selectedClient, setSelectedClient] = useState<ManagedClientDetails | null>(null);
  const [endpointViews, setEndpointViews] = useState<Array<{
    key: string;
    host: string;
    link: string;
    qr: string;
    servers: string[];
    roles: Array<'main' | 'main-parallel'>;
  }>>([]);
  const [stats, setStats] = useState<ManagedClientStats | null>(null);
  const [newEmail, setNewEmail] = useState('');
  const [newFlow, setNewFlow] = useState<'xtls-rprx-vision' | ''>('xtls-rprx-vision');

  async function refreshPanelClients() {
    setPanelLoading(true);
    try { setPanelClients(await window.cascade.clients.listPanel()); }
    catch (e) { useAppStore.getState().notify('error', errorText(e)); }
    finally { setPanelLoading(false); }
  }
  useEffect(() => { if (deployInfo?.status === 'ready') void refreshPanelClients(); }, [deployInfo?.status]);

  async function openClient(client: ManagedClientSummary) {
    try {
      // Two separate PanelApiClient sessions (and two SSH forwards) racing on the
      // same panel session caused intermittent auth/tunnel failures. Fetch in order.
      const details = await window.cascade.clients.getPanel(client.email);
      const endpoints = details.endpoints?.length ? details.endpoints : [{
        serverId: 'primary',
        label: 'MAIN',
        host: details.host,
        sshHost: details.host,
        role: 'main' as const,
        port: details.clientPort,
        link: details.link,
      }];
      const grouped = new Map<string, { host: string; link: string; servers: string[]; roles: Array<'main' | 'main-parallel'> }>();
      for (const endpoint of endpoints) {
        const serverLabel = `${endpoint.label} (${endpoint.sshHost})`;
        const existing = grouped.get(endpoint.link);
        if (existing) {
          if (!existing.servers.includes(serverLabel)) existing.servers.push(serverLabel);
          if (!existing.roles.includes(endpoint.role)) existing.roles.push(endpoint.role);
        } else {
          grouped.set(endpoint.link, {
            host: endpoint.host,
            link: endpoint.link,
            servers: [serverLabel],
            roles: [endpoint.role],
          });
        }
      }
      const views = await Promise.all(
        [...grouped.values()].map(async (group, index) => ({
          key: `${index}-${group.host}`,
          ...group,
          qr: await window.cascade.clients.makeQr(group.link),
        })),
      );
      const primaryQr = views.find((view) => view.roles.includes('main'))?.qr ?? views[0]?.qr ?? await window.cascade.clients.makeQr(details.link);
      setSelectedClient(details);
      setEndpointViews(views);
      setLink(details.link);
      setQr(primaryQr);
      setStats(await window.cascade.clients.getPanelStats(client.email));
    } catch (e) { useAppStore.getState().notify('error', errorText(e)); }
  }
  async function toggleClient(client: ManagedClientSummary) {
    try {
      await window.cascade.clients.updatePanel(client.email, { enable: !client.enable });
      useAppStore.getState().notify('success', `Клиент ${client.email} ${client.enable ? 'отключён' : 'включён'}.`);
      await refreshPanelClients();
    } catch (e) { useAppStore.getState().notify('error', errorText(e)); }
  }
  async function removeClient(client: ManagedClientSummary) {
    if (!window.confirm(`Удалить клиента «${client.email}» из 3x-ui? Это действие нельзя отменить.`)) return;
    try {
      await window.cascade.clients.deletePanel(client.email);
      useAppStore.getState().notify('success', `Клиент ${client.email} удалён.`);
      if (selectedClient?.email === client.email) setSelectedClient(null);
      await refreshPanelClients();
    } catch (e) { useAppStore.getState().notify('error', errorText(e)); }
  }
  async function createClient() {
    try {
      const email = newEmail.trim() || `client-${Date.now()}`;
      await window.cascade.clients.addPanel(email, newFlow);
      useAppStore.getState().notify('success', `Клиент ${email} создан.`);
      setNewEmail('');
      await refreshPanelClients();
    } catch (e) { useAppStore.getState().notify('error', errorText(e)); }
  }
  async function refreshStats() {
    if (!selectedClient) return;
    try { setStats(await window.cascade.clients.getPanelStats(selectedClient.email)); }
    catch (e) { useAppStore.getState().notify('error', errorText(e)); }
  }
  async function saveSelectedFlow(flow: 'xtls-rprx-vision' | '') {
    if (!selectedClient) return;
    try {
      await window.cascade.clients.updatePanel(selectedClient.email, { flow });
      setSelectedClient({ ...selectedClient, flow });
      useAppStore.getState().notify('success', `Flow клиента ${selectedClient.email} обновлён.`);
      await refreshPanelClients();
    } catch (e) { useAppStore.getState().notify('error', errorText(e)); }
  }

  return <>
    <PageHeading eyebrow="Доступ пользователей" title="Клиенты" description="Общий список клиентов для основного и параллельных MAIN. Клиентские ключи, SNI и ссылки не зависят от конкретного MAIN." />

    {activeMains.length > 1 && (
      <Notice severity="info" sx={{ mb: 2 }}>
        Клиенты и серверные SNI общие для активных MAIN: {activeMains.map((server) => `${server.label} (${server.publicHost ?? server.host})`).join(', ')}.
        Список ниже — объединённый: добавление, изменение и удаление клиента синхронизируются на все активные MAIN.
      </Notice>
    )}

    {parallelMains.length > 0 && (
      <SectionCard
        title="Панели параллельных MAIN"
        subtitle="У каждого MAIN своя панель 3x-ui на 127.0.0.1; вход в неё возможен только через SSH-туннель"
        sx={{ mb: 2 }}
      >
        <Stack spacing={1.5}>
          {parallelMains.map((server) => {
            const info = parallelPanelInfo[server.id];
            return (
              <Paper key={server.id} variant="outlined" sx={{ p: 1.5 }}>
                <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1} sx={{ alignItems: { xs: 'flex-start', sm: 'center' }, justifyContent: 'space-between' }}>
                  <Box>
                    <Typography variant="subtitle2" sx={{ fontWeight: 700 }}>
                      {server.label} — {server.publicHost ?? server.host}
                    </Typography>
                    <Typography variant="caption" color="text.secondary">
                      SSH {server.host}:{server.sshPort} · клиентский порт {cascade?.settings.clientPort ?? 443}
                      {server.publicHost ? ` · домен клиентов ${server.publicHost}` : ' · без публичного домена'}
                    </Typography>
                  </Box>
                  <StatusChip tone="green" label="Подключён к AUX" />
                </Stack>
                {info ? (
                  <Stack spacing={0.5} sx={{ mt: 1.25 }}>
                    <Stack direction="row" spacing={1} sx={{ alignItems: 'center', flexWrap: 'wrap' }}>
                      <Typography variant="caption" color="text.secondary">Логин 3x-ui:</Typography>
                      <Typography variant="caption" sx={{ fontFamily: 'monospace' }}>{info.panelUsername}</Typography>
                      <Button size="small" startIcon={<Copy size={12} />} onClick={() => void navigator.clipboard.writeText(info.panelUsername)}>копировать</Button>
                    </Stack>
                    <Stack direction="row" spacing={1} sx={{ alignItems: 'center', flexWrap: 'wrap' }}>
                      <Typography variant="caption" color="text.secondary">Пароль 3x-ui:</Typography>
                      <Typography variant="caption" sx={{ fontFamily: 'monospace' }}>{info.panelPassword}</Typography>
                      <Button size="small" startIcon={<Copy size={12} />} onClick={() => void navigator.clipboard.writeText(info.panelPassword)}>копировать</Button>
                    </Stack>
                    <Typography variant="caption" color="text.secondary">
                      Панель: <Box component="code">127.0.0.1:{info.panelPort}{info.panelBasePath}</Box> · target/SNI общие с каскадом
                    </Typography>
                    {info.publicPanelUrl ? (
                      <>
                        <Stack spacing={1} sx={{ width: '100%', mt: 0.5 }}>
                          <Paper variant="outlined" sx={{ p: 1, px: 1.5, overflowWrap: 'anywhere', fontFamily: 'monospace', fontSize: 12 }}>{info.publicPanelUrl}</Paper>
                          <Button variant="outlined" size="small" startIcon={<Copy size={14} />} onClick={() => void navigator.clipboard.writeText(info.publicPanelUrl!)}>Копировать</Button>
                        </Stack>
                        <Typography variant="caption" color="text.secondary" component="div">
                          Прямой HTTPS-доступ включён. {info.panelCertificate === 'letsencrypt-ip'
                            ? "Доверенный IP-сертификат Let's Encrypt с автообновлением."
                            : 'Самоподписанный сертификат — браузер покажет предупреждение; откройте TCP 80 и повторите операцию для доверенного сертификата.'}
                        </Typography>
                      </>
                    ) : (
                      <Typography variant="caption" color="text.secondary" component="div">
                        Панель доступна через SSH-туннель. Прямой доступ с этой вкладки не включён.
                      </Typography>
                    )}
                    <Box>
                      <ActionButton
                        variant="outlined"
                        size="small"
                        loading={clientAction === `expose-parallel-${server.id}`}
                        startIcon={<ExternalLink size={14} />}
                        onClick={() => void exposeParallelPanel(server)}
                      >
                        {info.publicPanelUrl ? 'Переоткрыть прямой доступ' : 'Открыть панель в интернет (HTTPS)'}
                      </ActionButton>
                    </Box>
                  </Stack>
                ) : (
                  <Typography variant="caption" color="text.secondary" component="div" sx={{ mt: 1 }}>
                    Данные панели защищены и появятся после успешного подключения MAIN.
                  </Typography>
                )}
              </Paper>
            );
          })}
        </Stack>
      </SectionCard>
    )}

    {deployInfo?.status === 'ready' && <SectionCard title="Все клиенты MAIN" subtitle={activeMains.length > 1 ? `Общий список MAIN: ${activeMains.map((server) => server.host).join(', ')}` : 'Список, ключи и управление через API 3x-ui'}
      action={<ActionButton variant="outlined" size="small" loading={panelLoading || clientAction === 'clients-refresh'} startIcon={<RefreshCw size={14} />} onClick={() => runClientAction('clients-refresh', refreshPanelClients)}>Обновить</ActionButton>} sx={{ mb: 2 }}>
      {panelClients.length === 0 ? <Typography variant="body2" color="text.secondary">Клиенты не загружены. Нажмите «Обновить».</Typography> : <TableContainer>
        <Table size="small">
          <TableHead><TableRow><TableCell>Клиент</TableCell><TableCell>UUID</TableCell><TableCell>Flow</TableCell><TableCell>Трафик</TableCell><TableCell>Статус</TableCell><TableCell align="right">Действия</TableCell></TableRow></TableHead>
          <TableBody>
            {panelClients.map((client) => <TableRow key={`${client.id}-${client.email}`} hover>
              <TableCell><Typography variant="body2" sx={{ fontWeight: 600 }}>{client.email}</Typography></TableCell>
              <TableCell sx={{ fontFamily: 'monospace' }}>{client.uuid.slice(0, 12)}…</TableCell>
              <TableCell>{client.flow || '—'}</TableCell>
              <TableCell>{fmtBytes(client.up + client.down)}</TableCell>
              <TableCell><StatusChip tone={client.online ? 'green' : client.enable ? 'yellow' : 'gray'} label={client.online ? 'Подключён' : client.enable ? 'Не подключён' : 'Отключён'} /></TableCell>
              <TableCell align="right">
                <Stack direction="row" spacing={0.5} useFlexGap sx={{ justifyContent: 'flex-end', flexWrap: 'wrap' }}>
                  <ActionButton variant="text" size="small" loading={clientAction === `client-open-${client.email}`} startIcon={<KeyRound size={14} />} onClick={() => runClientAction(`client-open-${client.email}`, () => openClient(client))}>Ключи</ActionButton>
                  <ActionButton variant="text" size="small" loading={clientAction === `client-toggle-${client.email}`} startIcon={<RefreshCw size={14} />} onClick={() => runClientAction(`client-toggle-${client.email}`, () => toggleClient(client))}>{client.enable ? 'Отключить' : 'Включить'}</ActionButton>
                  <ActionButton variant="text" size="small" color="error" loading={clientAction === `client-remove-${client.email}`} startIcon={<Trash2 size={14} />} onClick={() => runClientAction(`client-remove-${client.email}`, () => removeClient(client))}>Удалить</ActionButton>
                </Stack>
              </TableCell>
            </TableRow>)}
          </TableBody>
        </Table>
      </TableContainer>}
      <Grid container spacing={2} sx={{ alignItems: 'flex-end', mt: 2 }}>
        <Grid size={{ xs: 12, sm: 5 }}><Field label="Email нового клиента" value={newEmail} onChange={(e) => setNewEmail(e.target.value)} placeholder="client2" /></Grid>
        <Grid size={{ xs: 12, sm: 4 }}><SelectField label="Flow" value={newFlow} onChange={(e) => setNewFlow(e.target.value as 'xtls-rprx-vision' | '')}><option value="xtls-rprx-vision">xtls-rprx-vision</option><option value="">без flow</option></SelectField></Grid>
        <Grid size={{ xs: 12, sm: 3 }}><ActionButton variant="outlined" fullWidth loading={panelLoading || clientAction === 'client-create'} startIcon={<Plus size={14} />} onClick={() => runClientAction('client-create', createClient)}>Создать</ActionButton></Grid>
      </Grid>
    </SectionCard>}

    {deployInfo?.status === 'ready' && <SectionCard title="Первый клиент создан на MAIN" subtitle={`VLESS + Reality + Vision · ${deployInfo.mainHost}:${deployInfo.clientPort}`}
      action={<StatusChip tone="green" label="Проверено" />}>
      <Grid container spacing={3}>
        <Grid size={{ xs: 12, md: 4 }} sx={{ display: 'flex', justifyContent: 'center' }}>
          <Paper variant="outlined" sx={{ p: 1, bgcolor: 'common.white', width: 190, height: 190 }}>
            <Box component="img" src={deployInfo.clientQr} alt="QR-код клиентского подключения" sx={{ width: '100%', height: '100%', objectFit: 'contain' }} />
          </Paper>
        </Grid>
        <Grid size={{ xs: 12, md: 8 }}>
          <Stack spacing={1.5}>
            <Typography variant="subtitle2">Ссылка подключения</Typography>
            <Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}>
              <Paper variant="outlined" sx={{ p: 1, px: 1.5, flex: 1, minWidth: 0, overflowWrap: 'anywhere', fontFamily: 'monospace', fontSize: 12 }}>{deployInfo.clientLink}</Paper>
              <Button variant="outlined" startIcon={<Copy size={16} />} onClick={() => void navigator.clipboard.writeText(deployInfo.clientLink)}>Копировать</Button>
            </Stack>
            <Notice severity="success" icon={false}><Stack direction="row" spacing={1}><ShieldCheck size={16} /><span>{deployInfo.note}</span></Stack></Notice>
            <Paper variant="outlined" sx={{ p: 2 }}>
              <Typography variant="subtitle2" sx={{ mb: 1 }}>Учётные данные 3x-ui (сохраните их в безопасном месте)</Typography>
              <Stack spacing={0.75}>
                <Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}><Typography variant="body2" color="text.secondary">Логин:</Typography><Typography variant="body2" sx={{ fontFamily: 'monospace' }}>{deployInfo.panelUsername}</Typography><Button size="small" startIcon={<Copy size={14} />} onClick={() => void navigator.clipboard.writeText(deployInfo.panelUsername)}>копировать</Button></Stack>
                <Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}><Typography variant="body2" color="text.secondary">Пароль:</Typography><Typography variant="body2" sx={{ fontFamily: 'monospace' }}>{deployInfo.panelPassword}</Typography><Button size="small" startIcon={<Copy size={14} />} onClick={() => void navigator.clipboard.writeText(deployInfo.panelPassword)}>копировать</Button></Stack>
                <Typography variant="body2" color="text.secondary">Панель: <Box component="code">127.0.0.1:{deployInfo.panelPort}{deployInfo.panelBasePath}</Box></Typography>
              </Stack>
            </Paper>
            {panelUrl ? <>
              <Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}>
                <Paper variant="outlined" sx={{ p: 1, px: 1.5, flex: 1, overflowWrap: 'anywhere', fontFamily: 'monospace', fontSize: 12 }}>{panelUrl}</Paper>
                <Button variant="outlined" startIcon={<Copy size={16} />} onClick={() => void navigator.clipboard.writeText(panelUrl)}>Копировать</Button>
              </Stack>
              <Typography variant="caption" color="text.secondary">Прямой HTTPS-доступ включён. {panelCert === 'letsencrypt-ip' ? "Доверенный IP-сертификат Let's Encrypt с автообновлением." : 'Самоподписанный сертификат — браузер покажет предупреждение; откройте TCP 80 и повторите операцию для доверенного сертификата.'} Откройте TCP {deployInfo.panelPort} в firewall провайдера, если доступ извне не идёт.</Typography>
            </> : <Typography variant="caption" color="text.secondary">Панель доступна через SSH-туннель. Прямой доступ с этой вкладки не включён; пароль — только через SSH-туннель.</Typography>}
            <Box><ActionButton variant="outlined" size="small" loading={clientAction === 'expose-panel'} startIcon={<ExternalLink size={14} />} onClick={() => runClientAction('expose-panel', exposePanel)} disabled={!deployInfo}>{panelUrl ? 'Переоткрыть прямой доступ' : 'Открыть панель в интернет (HTTPS)'}</ActionButton></Box>
          </Stack>
        </Grid>
      </Grid>
    </SectionCard>}

    {link && qr && <Modal
      title="Данные подключения"
      subtitle={selectedClient
        ? `Клиент ${selectedClient.email}${endpointViews.length > 1 ? ` · ссылки для MAIN (${endpointViews.length})` : ''}`
        : 'VLESS + Reality + Vision'}
      onClose={() => { setLink(''); setQr(''); setEndpointViews([]); setSelectedClient(null); setStats(null); }}
    >
      <Stack spacing={2}>
        {endpointViews.length > 1 && (
          <Notice severity="info">
            Ключи, UUID, shortId и SNI у ссылок одинаковые — отличается только адрес MAIN. Можно выдать пользователю обе
            ссылки или одну общую доменную, если оба MAIN используют один домен с двумя A-записями.
          </Notice>
        )}
        <Grid container spacing={2}>
          {endpointViews.map((view) => (
            <Grid key={view.key} size={{ xs: 12, md: endpointViews.length > 1 ? 6 : 12 }}>
              <Paper variant="outlined" sx={{ p: 2, height: '100%' }}>
                <Stack spacing={1.5} sx={{ alignItems: 'center' }}>
                  <Box>
                    <Typography variant="subtitle2" sx={{ textAlign: 'center' }}>
                      {view.roles.length === 2
                        ? 'Общий домен для всех MAIN'
                        : view.roles.includes('main')
                          ? 'Основной MAIN'
                          : 'Параллельный MAIN'}
                    </Typography>
                    <Typography variant="caption" color="text.secondary" component="div" sx={{ textAlign: 'center' }}>
                      {view.servers.join(' · ')}
                    </Typography>
                    <Typography variant="caption" color="text.secondary" component="div" sx={{ textAlign: 'center' }}>
                      Адрес в ссылке: {view.host}
                    </Typography>
                  </Box>
                  <Paper variant="outlined" sx={{ p: 1, bgcolor: 'common.white', width: 200, height: 200 }}>
                    <Box component="img" src={view.qr} alt={`QR-код VLESS ${view.host}`} sx={{ width: '100%', height: '100%', objectFit: 'contain' }} />
                  </Paper>
                  <Typography variant="caption" color="text.secondary" sx={{ textAlign: 'center' }}>
                    Отсканируйте QR-код в клиенте
                  </Typography>
                  <Stack spacing={1} sx={{ width: '100%' }}>
                    <Paper variant="outlined" sx={{ p: 1, px: 1.5, minWidth: 0, overflowWrap: 'anywhere', fontFamily: 'monospace', fontSize: 12 }}>{view.link}</Paper>
                    <Button variant="outlined" fullWidth startIcon={<Copy size={16} />} onClick={() => void navigator.clipboard.writeText(view.link)}>Копировать</Button>
                  </Stack>
                </Stack>
              </Paper>
            </Grid>
          ))}
        </Grid>
        {selectedClient && <Stack spacing={2}>
          <Paper variant="outlined" sx={{ p: 2 }}>
            <Grid container spacing={2}>
              <Grid size={{ xs: 12, sm: 6 }}><Typography variant="caption" color="text.secondary">UUID</Typography><Typography variant="body2" sx={{ fontFamily: 'monospace', overflowWrap: 'anywhere' }}>{selectedClient.uuid}</Typography></Grid>
              <Grid size={{ xs: 12, sm: 6 }}><Typography variant="caption" color="text.secondary">Public key</Typography><Typography variant="body2" sx={{ fontFamily: 'monospace', overflowWrap: 'anywhere' }}>{selectedClient.publicKey}</Typography></Grid>
              <Grid size={{ xs: 12, sm: 4 }}><Typography variant="caption" color="text.secondary">Short ID</Typography><Typography variant="body2" sx={{ fontFamily: 'monospace' }}>{selectedClient.shortId}</Typography></Grid>
              <Grid size={{ xs: 12, sm: 4 }}><Typography variant="caption" color="text.secondary">SNI</Typography><Typography variant="body2">{selectedClient.sni}</Typography></Grid>
              <Grid size={{ xs: 12, sm: 4 }}><Typography variant="caption" color="text.secondary">Порт MAIN</Typography><Typography variant="body2">{selectedClient.clientPort}</Typography></Grid>
            </Grid>
          </Paper>
          <Stack direction="row" spacing={1} sx={{ alignItems: 'flex-end' }}>
            <Box sx={{ flex: 1 }}><SelectField label="Flow" value={selectedClient.flow} onChange={(e) => setSelectedClient({ ...selectedClient, flow: e.target.value as 'xtls-rprx-vision' | '' })}><option value="xtls-rprx-vision">xtls-rprx-vision</option><option value="">без flow</option></SelectField></Box>
            <ActionButton variant="outlined" loading={clientAction === 'client-save-flow'} startIcon={<Save size={14} />} onClick={() => runClientAction('client-save-flow', () => saveSelectedFlow(selectedClient.flow as 'xtls-rprx-vision' | ''))}>Сохранить</ActionButton>
          </Stack>
          {stats && <Paper variant="outlined" sx={{ p: 2 }}>
            <Stack direction="row" sx={{alignItems: 'center', justifyContent: 'space-between',  mb: 1.5 }}>
              <Typography variant="subtitle2">Статистика</Typography>
              <ActionButton variant="outlined" size="small" loading={clientAction === 'client-stats'} startIcon={<RefreshCw size={14} />} onClick={() => runClientAction('client-stats', refreshStats)}>Обновить</ActionButton>
            </Stack>
            <Grid container spacing={2}>
              <Stat label="Сейчас" value={stats.online ? 'Подключён' : stats.enable ? 'Не подключён' : 'Отключён'} />
              <Stat label="Трафик всего" value={fmtBytes(stats.usedTraffic)} />
              <Stat label="Отправлено / получено" value={stats.up + stats.down > 0 ? `${fmtBytes(stats.up)} / ${fmtBytes(stats.down)}` : '—'} />
              <Stat label="Лимит трафика" value={stats.totalGB > 0 ? fmtBytes(stats.totalGB) : 'без лимита'} />
              <Stat label="Истекает" value={stats.expiryTime > 0 ? fmtDate(stats.expiryTime) : 'никогда'} />
              <Stat label="За всё время" value={fmtBytes(stats.lifetimeUp + stats.lifetimeDown)} />
              <Stat label="Последний вход" value={fmtDate(stats.lastOnline)} />
              <Stat label="Обновление подписки" value={fmtDate(stats.lastSubFetch)} />
              <Stat label="Сброс трафика" value={stats.resetInfo} />
            </Grid>
            <Typography variant="subtitle2" sx={{ mt: 2, mb: 1 }}>IP-лог</Typography>
            {stats.ipLogWarning && <Notice severity="warning" icon={false} sx={{ mb: 1 }}>{stats.ipLogWarning}</Notice>}
            {stats.ips.length ? <Stack spacing={0.75}>{stats.ips.map((item, index) => <Stack key={`${item.ip}-${item.firstSeen ?? index}`} direction="row" spacing={1} sx={{ justifyContent: 'space-between', alignItems: 'center' }}>
              <Stack direction="row" spacing={1} sx={{ alignItems: 'center', minWidth: 0 }}>
                <Typography variant="body2" sx={{ fontFamily: 'monospace' }}>{item.ip}</Typography>
                {item.node && <Typography variant="caption" color="text.secondary">{item.node}</Typography>}
                {item.online && <StatusChip tone="green" label="сейчас" />}
              </Stack>
              <Typography variant="caption" color="text.secondary" sx={{ textAlign: 'right' }}>{fmtIpSession(item)}</Typography>
            </Stack>)}</Stack> : <Typography variant="body2" color="text.secondary">{stats.ipLogWarning ? 'В локальной истории пока нет записей.' : 'IP-записей пока нет. 3x-ui отдаёт IP только тех клиентов, кто был онлайн за последние ~30 минут.'}</Typography>}
            <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 1 }}>
              Приложение периодически сохраняет IP в локальную историю на этом компьютере, пока оно запущено, поэтому записи не исчезают через 30 минут.
            </Typography>
            <Typography variant="subtitle2" sx={{ mt: 2, mb: 1 }}>Устройства</Typography>
            {stats.devices.length ? <Stack spacing={0.75}>{stats.devices.map((device) => <Stack key={device.id} direction="row" spacing={1} sx={{ justifyContent: 'space-between' }}><Typography variant="body2">{[device.deviceOs, device.osVersion, device.deviceModel].filter(Boolean).join(' ') || 'Устройство'}</Typography><Typography variant="caption" color="text.secondary">{device.lastSeen ? fmtDate(device.lastSeen) : '—'}</Typography></Stack>)}</Stack> : <Typography variant="body2" color="text.secondary">Устройства не зарегистрированы.</Typography>}
          </Paper>}
        </Stack>}
      </Stack>
    </Modal>}

    {!deployInfo && <Notice severity="warning">Каскад ещё не развёрнут. Завершите Stage 3, чтобы управлять клиентами из приложения.</Notice>}
  </>;
}

function Stat({ label, value }: { label: string; value: React.ReactNode }) {
  return <Grid size={{ xs: 12, sm: 4 }}>
    <Typography variant="caption" color="text.secondary">{label}</Typography>
    <Typography variant="body2">{value}</Typography>
  </Grid>;
}

function fmtIpSession(item: ClientIpRecord): string {
  if (item.firstSeen && item.lastSeen) {
    return item.lastSeen - item.firstSeen >= 60_000
      ? `${fmtDate(item.firstSeen)} — ${fmtDate(item.lastSeen)}`
      : fmtDate(item.lastSeen);
  }
  return fmtLogTime(item.time);
}
