import React from 'react';
import { Box, Grid, Paper, Stack, Typography } from '@mui/material';
import { Check, CircleDot, ListChecks, Server, Shield, ShieldCheck, Wifi, X } from 'lucide-react';
import type { ServerRecord } from '@shared/types';
import { ActionButton, EmptyState, Notice, PageHeading, StatusChip } from '../ui';
import { roleLabel, statusLabel } from '../format';

export function SecurityPage({ servers, onPreflight, onHarden, onTest, busy }: { servers: ServerRecord[]; onPreflight: (server: ServerRecord) => void; onHarden: () => void; onTest: (id: string) => void; busy: boolean }) {
  return <>
    <PageHeading eyebrow="Соответствие эталону" title="Безопасность" description="Состояние SSH, firewall и базовой защиты. Харденинг выполняется только после явного подтверждения."
      actions={<ActionButton variant="contained" color="error" action="hardening-preview" onClick={onHarden} startIcon={<Shield size={15} />} disabled={!servers.length}>Применить харденинг</ActionButton>} />
    <Notice severity="success" sx={{ mb: 2 }}>Требование по SSH-паролю сохранено: PasswordAuthentication yes · PermitRootLogin yes · MaxAuthTries 3 · Fail2ban maxretry 3. Приложение дополнительно поддерживает TOFU host key и circuit breaker.</Notice>
    {servers.length ? <Stack spacing={1.5}>{servers.map((server) => <Paper key={server.id} sx={{ p: 2 }}>
      <Stack direction="row" spacing={1.5} sx={{alignItems: 'center',  mb: 2 }}>
        <Box sx={{ width: 40, height: 40, borderRadius: 1.5, display: 'grid', placeItems: 'center', bgcolor: 'action.hover', color: 'primary.main' }}><Server size={20} /></Box>
        <Box sx={{ flex: 1, minWidth: 0 }}>
          <Typography variant="subtitle1" sx={{ fontWeight: 700 }}>{server.label}</Typography>
          <Typography variant="caption" color="text.secondary">{server.host} · {roleLabel(server.role)}</Typography>
        </Box>
        <StatusChip tone={server.status === 'ready' ? 'green' : 'yellow'} label={statusLabel(server.status)} />
      </Stack>
      <Grid container spacing={1.5} sx={{ mb: 2 }}>
        <SecurityCheck label="SSH host key" state={server.hostKeyFingerprint ? 'ok' : 'warn'} value={server.hostKeyFingerprint ? 'Закреплён' : 'Не подтверждён'} />
        <SecurityCheck label="SSH-подключение" state={server.status === 'ready' ? 'ok' : 'warn'} value={server.status === 'ready' ? 'Доступно' : 'Нужна проверка'} />
        <SecurityCheck label="Ubuntu 24.04" state={server.osVersion === '24.04' ? 'ok' : 'neutral'} value={server.osVersion ? server.osVersion : 'Не проверена'} />
        <SecurityCheck label="Харденинг" state="neutral" value="Не подтверждён" />
      </Grid>
      <Stack direction="row" spacing={1} useFlexGap sx={{ flexWrap: 'wrap' }}>
        <ActionButton variant="outlined" size="small" action={`preflight-${server.id}`} onClick={() => onPreflight(server)} startIcon={<ListChecks size={14} />} disabled={!server.hostKeyFingerprint || busy}>Preflight</ActionButton>
        <ActionButton variant="outlined" size="small" action={`server-test-${server.id}`} onClick={() => onTest(server.id)} startIcon={<Wifi size={14} />} disabled={!server.hostKeyFingerprint || busy}>Проверить SSH</ActionButton>
      </Stack>
    </Paper>)}</Stack> : <EmptyState icon={<ShieldCheck size={26} />} title="Нет серверов для аудита" text="Добавьте серверы, подтвердите SSH host key и выполните read-only preflight." />}
    <Notice severity="info" sx={{ mt: 2 }}>Расширенный SecurityAuditor (fail2ban bans, обновления, listen ports, reboot-required и диск) будет включён следующим этапом разработки. Текущий экран не заявляет непроверенные значения как факты.</Notice>
  </>;
}

function SecurityCheck({ label, state, value }: { label: string; state: 'ok' | 'warn' | 'bad' | 'neutral'; value: string }) {
  const color = state === 'ok' ? 'success.main' : state === 'bad' ? 'error.main' : state === 'warn' ? 'warning.main' : 'text.disabled';
  const icon = state === 'ok' ? <Check size={15} /> : state === 'bad' ? <X size={15} /> : <CircleDot size={15} />;
  return <Grid size={{ xs: 12, sm: 6, md: 3 }}>
    <Paper variant="outlined" sx={{ p: 1.5, height: '100%' }}>
      <Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}>
        <Box sx={{ color, display: 'flex' }}>{icon}</Box>
        <Box sx={{ minWidth: 0 }}>
          <Typography variant="caption" color="text.secondary" noWrap>{label}</Typography>
          <Typography variant="body2" sx={{ fontWeight: 600 }} noWrap>{value}</Typography>
        </Box>
      </Stack>
    </Paper>
  </Grid>;
}
