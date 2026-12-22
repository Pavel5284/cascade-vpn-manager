import React from 'react';
import { Avatar, Box, Button, Paper, Stack, Typography } from '@mui/material';
import { ArrowLeftRight, Globe2, KeyRound, ListChecks, Plus, RotateCcw, Server, Trash2, Wifi } from 'lucide-react';
import type { ServerRecord } from '@shared/types';
import { ActionButton, EmptyState, Notice, PageHeading, StatusChip } from '../ui';
import { roleLabel, statusLabel } from '../format';

export function ServersPage({ servers, canReplaceMain, onReplaceMain, canReplaceAux, onReplaceAux, canDeployParallel, onDeployParallel, onSyncParallel, onAdd, onTest, onPreflight, onRemove, onResetBreaker, onEditDomain, busy }: {
  servers: ServerRecord[];
  canReplaceMain: boolean;
  onReplaceMain: () => void;
  canReplaceAux: boolean;
  onReplaceAux: () => void;
  canDeployParallel: boolean;
  onDeployParallel: (server: ServerRecord) => void;
  onSyncParallel: (server: ServerRecord) => void;
  onAdd: () => void;
  onTest: (id: string) => void;
  onPreflight: (server: ServerRecord) => void;
  onRemove: (server: ServerRecord) => void;
  onResetBreaker: (id: string) => void;
  onEditDomain: (server: ServerRecord) => void;
  busy: boolean;
}) {
  return <>
    <PageHeading eyebrow="Управление VPS" title="Серверы" description="SSH-реквизиты, роли, отпечатки host key и первичная диагностика."
      actions={<><Button variant="outlined" onClick={onReplaceMain} disabled={!canReplaceMain || busy} startIcon={<ArrowLeftRight size={16} />} title={canReplaceMain ? 'Перевести каскад на другой MAIN' : 'Добавьте второй сервер с ролью MAIN и подтвердите его host key'}>Заменить MAIN</Button><Button variant="outlined" onClick={onReplaceAux} disabled={!canReplaceAux || busy} startIcon={<ArrowLeftRight size={16} />} title={canReplaceAux ? 'Перевести каскад на другой AUX или вернуть выведенный сервер' : 'Добавьте второй сервер с ролью AUX или «Резервный AUX» либо используйте выведенный сервер и подтвердите его host key'}>Заменить AUX</Button><Button variant="contained" onClick={onAdd} startIcon={<Plus size={16} />}>Добавить сервер</Button></>} />
    <Notice severity="info" sx={{ mb: 2 }}>Пароли шифруются средствами операционной системы. При недоступности safeStorage они остаются только в памяти до выхода из приложения.</Notice>
    <Notice severity="info" sx={{ mb: 2 }}>Чтобы включить второй активный MAIN, добавьте сервер с ролью «MAIN · Параллельный», подтвердите его host key и нажмите «Подключить к AUX». Клиентские ключи и AUX сохраняются.</Notice>
    {servers.length === 0
      ? <EmptyState icon={<Server size={26} />} title="Список серверов пуст" text="Добавьте MAIN и AUX. Первое подключение начнётся с получения SSH host key — пароль до подтверждения ключа не отправляется." action={<Button variant="contained" onClick={onAdd} startIcon={<Plus size={16} />}>Добавить первый сервер</Button>} />
      : <Stack spacing={1.5}>{servers.map((server) => <ServerCard key={server.id} server={server} canDeployParallel={canDeployParallel} onDeployParallel={onDeployParallel} onSyncParallel={onSyncParallel} onTest={onTest} onPreflight={onPreflight} onRemove={onRemove} onResetBreaker={onResetBreaker} onEditDomain={onEditDomain} busy={busy} />)}</Stack>}
  </>;
}

function ServerCard({ server, canDeployParallel, onDeployParallel, onSyncParallel, onTest, onPreflight, onRemove, onResetBreaker, onEditDomain, busy }: {
  server: ServerRecord;
  canDeployParallel: boolean;
  onDeployParallel: (server: ServerRecord) => void;
  onSyncParallel: (server: ServerRecord) => void;
  onTest: (id: string) => void;
  onPreflight: (server: ServerRecord) => void;
  onRemove: (server: ServerRecord) => void;
  onResetBreaker: (id: string) => void;
  onEditDomain: (server: ServerRecord) => void;
  busy: boolean;
}) {
  return <Paper sx={{ p: 2 }}>
    <Stack direction={{ xs: 'column', md: 'row' }} spacing={2} sx={{ alignItems: { xs: 'stretch', md: 'center' } }}>
      <Avatar variant="rounded" sx={{ bgcolor: 'action.hover', color: 'primary.main', width: 44, height: 44 }}><Server size={22} /></Avatar>
      <Box sx={{ flex: 1, minWidth: 0 }}>
        <Stack direction="row" spacing={1} useFlexGap sx={{ alignItems: 'center', flexWrap: 'wrap' }}>
          <Typography variant="subtitle1" sx={{ fontWeight: 700 }}>{server.label}</Typography>
          <StatusChip tone={server.status === 'ready' ? 'green' : server.status === 'degraded' || server.status === 'down' ? 'red' : 'yellow'} label={statusLabel(server.status)} />
        </Stack>
        <Stack direction="row" spacing={2} useFlexGap sx={{flexWrap: 'wrap',  mt: 0.5 }}>
          <Typography variant="caption" color="text.secondary">{roleLabel(server.role)}</Typography>
          {server.role === 'main-parallel' && (
            <Typography variant="caption" color={server.parallelConnected ? 'success.main' : 'warning.main'}>
              {server.parallelConnected ? 'Подключён к AUX' : 'Не подключён к AUX'}
            </Typography>
          )}
          <Typography variant="caption" color="text.secondary">{server.host}:{server.sshPort}</Typography>
          <Typography variant="caption" color="text.secondary">{server.sshUser}</Typography>
          {server.publicHost && <Typography variant="caption" color="text.secondary">клиентам: {server.publicHost}</Typography>}
        </Stack>
        <Stack direction="row" spacing={0.5} sx={{alignItems: 'center',  mt: 0.75, color: 'text.secondary' }}>
          <KeyRound size={12} />
          <Typography variant="caption" sx={{ fontFamily: 'monospace' }}>{server.hostKeyFingerprint ? `Host key: ${server.hostKeyFingerprint.slice(0, 32)}…` : 'Host key не подтверждён'}</Typography>
        </Stack>
        {server.lastError && <Notice severity="error" sx={{ mt: 1 }}>{server.lastError}</Notice>}
      </Box>
      <Stack direction="row" spacing={0.5} useFlexGap sx={{ justifyContent: { xs: 'flex-start', md: 'flex-end' }, flexWrap: 'wrap' }}>
        {server.role === 'main-parallel' && server.parallelConnected && (
          <ActionButton
            variant="outlined"
            size="small"
            action={`parallel-main-sync-${server.id}`}
            onClick={() => onSyncParallel(server)}
            startIcon={<RotateCcw size={14} />}
            disabled={!canDeployParallel || busy}
            title="Скопировать актуальный список клиентов 3x-ui с основного MAIN на этот параллельный MAIN"
          >
            Синхронизировать клиентов
          </ActionButton>
        )}
        {server.role === 'main-parallel' && !server.parallelConnected && (
          <ActionButton
            variant="contained"
            size="small"
            action={`parallel-main-deploy-${server.id}`}
            onClick={() => onDeployParallel(server)}
            startIcon={<ArrowLeftRight size={14} />}
            disabled={!canDeployParallel || !server.hostKeyFingerprint || busy}
            title="Подключить второй активный MAIN к общему AUX"
          >
            Подключить к AUX
          </ActionButton>
        )}
        <ActionButton variant="outlined" size="small" action={`server-test-${server.id}`} onClick={() => onTest(server.id)} startIcon={<Wifi size={14} />} disabled={!server.hostKeyFingerprint || busy}>SSH</ActionButton>
        <ActionButton variant="outlined" size="small" action={`preflight-${server.id}`} onClick={() => onPreflight(server)} startIcon={<ListChecks size={14} />} disabled={!server.hostKeyFingerprint || busy}>Preflight</ActionButton>
        <Button variant="outlined" size="small" startIcon={<Globe2 size={14} />} onClick={() => onEditDomain(server)}>Домен</Button>
        <ActionButton iconOnly title="Сбросить circuit breaker" action={`breaker-${server.id}`} icon={<RotateCcw size={15} />} onClick={() => onResetBreaker(server.id)} disabled={busy} />
        <ActionButton iconOnly color="error" title="Удалить запись" action={`server-remove-${server.id}`} icon={<Trash2 size={15} />} onClick={() => onRemove(server)} disabled={busy} />
      </Stack>
    </Stack>
  </Paper>;
}
