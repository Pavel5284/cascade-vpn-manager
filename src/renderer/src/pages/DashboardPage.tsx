import React from 'react';
import {
  Box, Button, Chip, Divider, Grid, Paper, Stack, Typography
} from '@mui/material';
import {
  Activity, ArrowRight, Check, GitBranch, ListChecks, Network, Plus, RefreshCw, Server, ShieldCheck, Wifi
} from 'lucide-react';
import type { AuxDeployState, DeployInfo, MainDeployState, ServerRecord, Stage3DeployState } from '@shared/types';
import type { useAppStore } from '../store/useAppStore';
import { ActionButton, PageHeading, SectionCard, StatusChip } from '../ui';
import { fmtDate, statusLabel } from '../format';

export function DashboardPage({ profileCount, servers, mainServer, auxServer, cascade, linkCheck, auxDeployState, mainDeployState, stage3DeployState, deployInfo, onAdd, onCheck, onNewCascade, onOpenServers, busy }: {
  profileCount: number;
  servers: ServerRecord[]; mainServer?: ServerRecord; auxServer?: ServerRecord; cascade: ReturnType<typeof useAppStore.getState>['cascade']; linkCheck: ReturnType<typeof useAppStore.getState>['linkCheck'];
  auxDeployState: AuxDeployState | null; mainDeployState: MainDeployState | null; stage3DeployState: Stage3DeployState | null; deployInfo: DeployInfo | null;
  onAdd: () => void; onCheck: () => void; onNewCascade: () => void; onOpenServers: () => void; busy: boolean;
}) {
  const configured = Boolean(mainServer && auxServer && cascade);
  const serversReady = Boolean(mainServer?.hostKeyFingerprint && auxServer?.hostKeyFingerprint);
  const cascadeReady = auxDeployState?.status === 'ready' && mainDeployState?.status === 'ready';
  const activated = cascadeReady && stage3DeployState?.status === 'ready' && deployInfo?.status === 'ready';
  const status = activated ? 'green' : serversReady && cascade ? 'yellow' : 'gray';

  const summary = [
    { label: 'Серверы', value: <>{servers.length} <Typography component="span" variant="body2" color="text.secondary">/ 2</Typography></>, icon: <Server size={18} />, tone: 'primary' },
    { label: 'Доступны по SSH', value: <>{servers.filter((s) => s.status === 'ready').length} <Typography component="span" variant="body2" color="text.secondary">узла</Typography></>, icon: <Activity size={18} />, tone: 'success' },
    { label: 'Каскады', value: profileCount, icon: <Network size={18} />, tone: 'info' },
    { label: 'Статус безопасности', value: activated ? 'Настроен' : servers.length ? 'Не проверен' : '—', icon: <ShieldCheck size={18} />, tone: 'warning' }
  ];

  return <>
    <PageHeading eyebrow="Инфраструктура" title="Обзор каскада" description="Состояние серверов, связности и компонентов VPN в одном месте."
      actions={<><ActionButton variant="outlined" action="connectivity" onClick={onCheck} startIcon={<RefreshCw size={16} />} disabled={!servers.length}>Проверить связность</ActionButton><Button variant="contained" onClick={onNewCascade} startIcon={<Plus size={16} />}>Новый каскад</Button></>} />

    <Grid container spacing={2} sx={{ mb: 3 }}>
      {summary.map((item) => (
        <Grid key={item.label} size={{ xs: 12, sm: 6, lg: 3 }}>
          <Paper sx={{ p: 2, display: 'flex', alignItems: 'center', gap: 2, height: '100%' }}>
            <Box sx={{ width: 44, height: 44, borderRadius: 1.5, display: 'grid', placeItems: 'center', bgcolor: `${item.tone}.main`, color: `${item.tone}.contrastText` }}>{item.icon}</Box>
            <Box>
              <Typography variant="body2" color="text.secondary">{item.label}</Typography>
              <Typography variant="h5" sx={{ fontWeight: 600 }}>{item.value}</Typography>
            </Box>
          </Paper>
        </Grid>
      ))}
    </Grid>

    <Paper sx={{ p: 2.5, mb: 3 }}>
      <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1.5} sx={{alignItems: { xs: 'flex-start', sm: 'center' }, justifyContent: 'space-between',  mb: 2 }}>
        <Box>
          <Typography variant="h6">Топология сети</Typography>
          <Typography variant="body2" color="text.secondary">Клиент → MAIN → AUX → Интернет</Typography>
        </Box>
        <StatusChip tone={status} label={status === 'green' ? 'Каскад активен' : status === 'yellow' ? 'Требуется проверка' : 'Не настроено'} small={false} />
      </Stack>

      <Stack direction={{ xs: 'column', lg: 'row' }} spacing={2} sx={{ alignItems: 'stretch' }}>
        <TopologyEndpoint icon={<Wifi size={20} />} title="Клиенты" caption="Телефон · ПК" />
        <TopologyLink label="VLESS + Reality" />
        <NodeCard role="main" server={mainServer} emptyAction={onAdd} ready={mainDeployState?.status === 'ready'} />
        <TopologyLink label="VLESS + Reality" />
        <NodeCard role="aux" server={auxServer} emptyAction={onAdd} ready={auxDeployState?.status === 'ready'} />
        <TopologyLink label="Интернет" />
      </Stack>

      <Stack direction="row" spacing={2} useFlexGap sx={{flexWrap: 'wrap',  mt: 2, color: 'text.secondary' }}>
        <Stack direction="row" spacing={0.75} sx={{ alignItems: 'center' }}><Box sx={{ width: 8, height: 8, borderRadius: '50%', bgcolor: 'success.main' }} /><Typography variant="caption">MAIN — прямой выход РФ-трафика</Typography></Stack>
        <Stack direction="row" spacing={0.75} sx={{ alignItems: 'center' }}><Box sx={{ width: 8, height: 8, borderRadius: '50%', bgcolor: 'info.main' }} /><Typography variant="caption">AUX — внешний выход</Typography></Stack>
        <Typography variant="caption">Линии — логическая схема, не подтверждение трафика</Typography>
      </Stack>
    </Paper>

    {!configured && <NoticeDash onOpenServers={onOpenServers} />}

    <Grid container spacing={2}>
      <Grid size={{ xs: 12, md: 6 }}>
        <SectionCard title="Последняя проверка" subtitle={linkCheck ? fmtDate(linkCheck.checkedAt) : 'Проверка ещё не запускалась'}
          action={<Box sx={{ color: 'text.secondary' }}><Activity size={20} /></Box>}>
          {linkCheck ? <>
            <Typography variant="body2" sx={{ mb: 1.5 }}>{linkCheck.verdict}</Typography>
            <Stack direction="row" spacing={1} useFlexGap sx={{ flexWrap: 'wrap' }}>
              {linkCheck.results.slice(0, 4).map((result, index) => (
                <Chip key={index} size="small" variant="outlined" label={`${result.kind.toUpperCase()} · ${result.rttMs ? `${result.rttMs} мс` : result.ok ? 'OK' : 'FAIL'}`}
                  color={result.ok ? 'success' : 'error'} />
              ))}
            </Stack>
          </> : <Typography variant="body2" color="text.secondary">После проверки здесь появятся RTT, потери и краткий диагноз.</Typography>}
        </SectionCard>
      </Grid>
      <Grid size={{ xs: 12, md: 6 }}>
        <SectionCard title="Следующие шаги" subtitle={activated ? 'Все шаги завершены' : 'Для завершения первого запуска'}
          action={<Box sx={{ color: 'text.secondary' }}><ListChecks size={20} /></Box>}>
          <Stack spacing={1.5}>
            <NextStep done={serversReady} index="01" title="Добавить MAIN и AUX" caption="SSH и подтверждение host key" />
            <NextStep done={Boolean(cascade)} index="02" title="Создать каскад" caption="Порты, SNI и правила маршрутизации" />
            <NextStep done={cascadeReady} index="03" title="Установить компоненты" caption="Xray на AUX и 3x-ui на MAIN" />
            <NextStep done={activated} index="04" title="Активировать каскад" caption="Клиентский inbound, routing, firewall и E2E" />
          </Stack>
        </SectionCard>
      </Grid>
    </Grid>
  </>;
}

function NextStep({ done, index, title, caption }: { done: boolean; index: string; title: string; caption: string }) {
  return <Stack direction="row" spacing={1.5} sx={{ alignItems: 'center' }}>
    <Box sx={{ width: 28, height: 28, borderRadius: 1, display: 'grid', placeItems: 'center', flexShrink: 0, border: 1, borderColor: done ? 'success.main' : 'divider', color: done ? 'success.main' : 'text.secondary', typography: 'caption', fontWeight: 700 }}>
      {done ? <Check size={14} /> : index}
    </Box>
    <Box>
      <Typography variant="body2" sx={{ fontWeight: 600 }}>{title}</Typography>
      <Typography variant="caption" color="text.secondary">{caption}</Typography>
    </Box>
  </Stack>;
}

function TopologyEndpoint({ icon, title, caption }: { icon: React.ReactNode; title: string; caption: string }) {
  return <Stack spacing={0.75} sx={{alignItems: 'center', justifyContent: 'center',  minWidth: 90, p: 1 }}>
    <Box sx={{ width: 48, height: 48, borderRadius: 2, display: 'grid', placeItems: 'center', bgcolor: 'action.hover', color: 'text.secondary' }}>{icon}</Box>
    <Typography variant="body2" sx={{ fontWeight: 600 }}>{title}</Typography>
    <Typography variant="caption" color="text.secondary">{caption}</Typography>
  </Stack>;
}

function TopologyLink({ label }: { label: string }) {
  return <Stack direction={{ xs: 'row', lg: 'column' }} spacing={1} sx={{alignItems: 'center', justifyContent: 'center',  color: 'text.secondary', flex: 1, minWidth: 80 }}>
    <Typography variant="caption" noWrap>{label}</Typography>
    <Stack direction="row" spacing={0.5} sx={{alignItems: 'center',  width: '100%' }}>
      <Divider sx={{ flex: 1, borderColor: 'primary.main', borderBottomWidth: 2 }} />
      <ArrowRight size={16} />
    </Stack>
  </Stack>;
}

function NodeCard({ role, server, emptyAction, ready }: { role: 'main' | 'aux'; server?: ServerRecord; emptyAction: () => void; ready?: boolean }) {
  const isMain = role === 'main';
  return <Paper variant="outlined" sx={{ p: 2, minWidth: 220, flex: 1, borderColor: isMain ? 'success.main' : 'info.main', borderStyle: server ? 'solid' : 'dashed' }}>
    <Stack direction="row" spacing={1} sx={{ alignItems: 'center', justifyContent: 'space-between' }}>
      <Chip size="small" label={isMain ? 'MAIN' : 'AUX'} color={isMain ? 'success' : 'info'} variant="outlined" />
      <Stack direction="row" spacing={0.5} sx={{ alignItems: 'center' }}>
        <Box sx={{ width: 7, height: 7, borderRadius: '50%', bgcolor: server?.status === 'ready' ? 'success.main' : 'warning.main' }} />
        <Typography variant="caption" color="text.secondary">{server ? statusLabel(server.status) : 'Не добавлен'}</Typography>
      </Stack>
    </Stack>
    <Box sx={{ color: isMain ? 'success.main' : 'info.main', my: 1.5 }}><Server size={24} /></Box>
    <Typography variant="body2" sx={{ fontWeight: 700 }} noWrap>{server?.label ?? (isMain ? 'Главный сервер' : 'Выходной сервер')}</Typography>
    <Typography variant="caption" color="text.secondary">{server ? `${server.host}:${server.sshPort}` : 'IP-адрес не задан'}</Typography>
    <Divider sx={{ my: 1.25 }} />
    <Stack direction="row" spacing={1} sx={{ alignItems: 'center', justifyContent: 'space-between' }}>
      <Typography variant="caption" color="text.secondary">
        {ready ? (isMain ? '3x-ui + Xray · готово' : 'Xray core · готово') : (isMain ? 'План: 3x-ui + Xray' : 'План: Xray core')}
      </Typography>
      {server ? <Typography variant="caption" color="text.secondary">{server.arch ?? 'VPS'}</Typography>
        : <Button size="small" variant="text" startIcon={<Plus size={13} />} onClick={emptyAction}>Добавить</Button>}
    </Stack>
  </Paper>;
}

function NoticeDash({ onOpenServers }: { onOpenServers: () => void }) {
  return <Paper variant="outlined" sx={{ p: 2, mb: 3, display: 'flex', alignItems: 'center', gap: 2, flexWrap: 'wrap', borderColor: 'primary.main' }}>
    <Box sx={{ width: 48, height: 48, borderRadius: 2, display: 'grid', placeItems: 'center', color: 'primary.main', bgcolor: 'action.hover' }}><GitBranch size={26} /></Box>
    <Box sx={{ flex: 1, minWidth: 220 }}>
      <Typography variant="body2" sx={{ fontWeight: 700 }}>Каскад ещё не создан</Typography>
      <Typography variant="body2" color="text.secondary">Добавьте два VPS, подтвердите SSH-отпечатки и запустите мастер настройки.</Typography>
    </Box>
    <Button variant="contained" onClick={onOpenServers} endIcon={<ArrowRight size={16} />}>Добавить серверы</Button>
  </Paper>;
}
