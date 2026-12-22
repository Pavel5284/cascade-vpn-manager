import React, { useEffect, useState } from 'react';
import {
  Box,
  Button,
  Grid,
  Paper,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Typography,
} from '@mui/material';
import { Activity, CheckCircle2, ChevronLeft, ChevronRight, CircleX, RefreshCw } from 'lucide-react';
import type {
  CoverAutoEvent,
  CoverAutoStatus,
  LinkThroughputReport,
  ServerHealthReport,
  ServerMetrics,
  ServerRecord,
  VpnAvailabilityEvent,
} from '@shared/types';
import type { useAppStore } from '../store/useAppStore';
import { ActionButton, EmptyState, Notice, PageHeading, SectionCard } from '../ui';
import { fmtBitrate, fmtDate } from '../format';

export function MonitorPage({
  check,
  servers,
  health,
  resources,
  resourcesLoading,
  coverAuto,
  linkSpeed,
  linkSpeedLoading,
  vpnEvents,
  onCheck,
  onHealthCheck,
  onRefreshResources,
  onRefreshLinkSpeed,
  onRefreshCoverAuto,
}: {
  check: ReturnType<typeof useAppStore.getState>['linkCheck'];
  servers: ServerRecord[];
  health: ServerHealthReport | null;
  resources: ServerMetrics[] | null;
  resourcesLoading: boolean;
  coverAuto: CoverAutoStatus | null;
  linkSpeed: LinkThroughputReport | null;
  linkSpeedLoading: boolean;
  vpnEvents: VpnAvailabilityEvent[];
  onCheck: () => void;
  onHealthCheck: () => void;
  onRefreshResources: () => void;
  onRefreshLinkSpeed: () => void;
  onRefreshCoverAuto: () => void;
  busy: boolean;
}) {
  const rows = resources ?? health?.servers ?? [];
  const availabilityRows = [
    ...vpnEvents.map((event) => ({
      key: `app-${event.id}`,
      ts: event.ts,
      kind: event.kind,
      source: 'приложение',
      message: event.message,
    })),
    ...(coverAuto?.events ?? [])
      .filter((event) => event.action === 'vpn_up' || event.action === 'vpn_down')
      .map((event) => ({
        key: `agent-${event.ts}-${event.action}`,
        ts: event.ts,
        kind: event.action === 'vpn_up' ? ('up' as const) : ('down' as const),
        source: 'агент MAIN',
        message: event.reason,
      })),
  ]
    .sort((a, b) => b.ts - a.ts)
    .slice(0, 250);
  const mainCoverEvents = (coverAuto?.events ?? []).filter(
    (event) => event.scope === 'main' && event.action !== 'vpn_up' && event.action !== 'vpn_down',
  );
  const auxCoverEvents = (coverAuto?.events ?? []).filter(
    (event) => event.scope === 'aux' && event.action !== 'vpn_up' && event.action !== 'vpn_down',
  );
  return (
    <>
      <PageHeading
        eyebrow="Сетевая диагностика"
        title="Мониторинг"
        description="Проверка узлов, контроль каналов и диагностика точки отказа."
        actions={
          <ActionButton
            variant="contained"
            action="connectivity"
            onClick={onCheck}
            startIcon={<RefreshCw size={15} />}
            disabled={servers.length === 0}
          >
            Проверить связность
          </ActionButton>
        }
      />

      <Grid container spacing={2} sx={{ mb: 2.5 }}>
        <Grid size={{ xs: 12, sm: 4 }}>
          <Metric label="Последняя проверка" value={check ? fmtDate(check.checkedAt) : 'Нет данных'} />
        </Grid>
        <Grid size={{ xs: 12, sm: 4 }}>
          <Metric
            label="Успешно"
            value={check ? `${check.results.filter((r) => r.ok).length} / ${check.results.length}` : '—'}
          />
        </Grid>
        <Grid size={{ xs: 12, sm: 4 }}>
          <Metric
            label="Потери пакетов"
            value={
              check
                ? `${Math.round(check.results.filter((r) => r.lossPct !== undefined).reduce((a, r) => a + (r.lossPct ?? 0), 0) / Math.max(1, check.results.filter((r) => r.lossPct !== undefined).length))}%`
                : '—'
            }
          />
        </Grid>
      </Grid>

      <SectionCard
        title="Ресурсы серверов"
        subtitle={`CPU, память, диск, аптайм и сервисы · ${rows.length ? fmtDate(rows[0]?.checkedAt) : 'ожидание опроса'}`}
        action={
          <Stack direction="row" spacing={1}>
            <ActionButton
              variant="outlined"
              size="small"
              loading={resourcesLoading}
              onClick={onRefreshResources}
              startIcon={<RefreshCw size={14} />}
              disabled={!servers.length}
            >
              Обновить
            </ActionButton>
            <ActionButton
              variant="text"
              size="small"
              action="health"
              onClick={onHealthCheck}
              startIcon={<Activity size={14} />}
              disabled={!servers.length}
            >
              Полная проверка
            </ActionButton>
          </Stack>
        }
        sx={{ mb: 2 }}
      >
        {rows.length ? (
          <TableContainer>
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell>Сервер</TableCell>
                  <TableCell>CPU</TableCell>
                  <TableCell>Память</TableCell>
                  <TableCell>Диск (/)</TableCell>
                  <TableCell>Аптайм</TableCell>
                  <TableCell>Сервисы</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {rows.map((item) => (
                  <TableRow key={item.serverId} hover>
                    <TableCell>
                      <Typography variant="body2" sx={{ fontWeight: 600 }}>
                        {item.role} · {item.host}
                      </Typography>
                      {item.hostname && (
                        <Typography variant="caption" color="text.secondary">
                          {item.hostname}
                          {item.machineId ? ` · id ${item.machineId}` : ''}
                        </Typography>
                      )}
                    </TableCell>
                    <TableCell>
                      {item.ok ? `${item.cpuLoadPct ?? 0}% / ${item.cpuCores ?? '—'} яд.` : '—'}
                    </TableCell>
                    <TableCell>
                      {item.ok ? `${item.memUsedPct ?? 0}% из ${item.memTotalMb ?? '—'} МБ` : '—'}
                    </TableCell>
                    <TableCell>
                      {item.ok ? (
                        <>
                          <Typography variant="body2">{item.diskUsedPct ?? 0}% занято</Typography>
                          <Typography variant="caption" color="text.secondary">
                            {item.diskFreeGb !== undefined
                              ? `${fmtGb(item.diskFreeGb)} свободно`
                              : 'свободный объём неизвестен'}
                            {item.diskTotalGb !== undefined ? ` из ${fmtGb(item.diskTotalGb)}` : ''}
                          </Typography>
                        </>
                      ) : (
                        '—'
                      )}
                    </TableCell>
                    <TableCell>{item.ok ? `${item.uptimeHours ?? 0} ч` : '—'}</TableCell>
                    <TableCell>
                      <Stack direction="row" spacing={0.5} sx={{ alignItems: 'center' }}>
                        <Box
                          component="span"
                          sx={{ display: 'inline-flex', color: item.ok ? 'success.main' : 'error.main' }}
                        >
                          {item.ok ? <CheckCircle2 size={15} /> : <CircleX size={15} />}
                        </Box>
                        <Typography variant="body2" color={item.ok ? 'success.main' : 'error.main'}>
                          {item.ok ? 'SSH OK' : item.error || 'нет данных'}
                        </Typography>
                      </Stack>
                      <Typography variant="caption" color="text.secondary">
                        {item.services || item.loadAverage || ''}
                      </Typography>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </TableContainer>
        ) : (
          <Typography variant="body2" color="text.secondary">
            Опрос серверов ещё не выполнялся — откройте страницу или нажмите «Обновить».
          </Typography>
        )}

        {health && (
          <Stack spacing={1.5} sx={{ mt: 2 }}>
            <Notice severity={health.ok ? 'success' : 'warning'}>
              Сводка полной проверки · {fmtDate(health.checkedAt)}. {health.verdict}
            </Notice>
            {health.mains && health.mains.length > 1 ? (
              health.mains.map((main) => (
                <Stack key={main.serverId} spacing={1}>
                  <Typography variant="subtitle2" color="text.secondary">
                    {main.primary ? 'Основной MAIN' : 'Параллельный MAIN'} · {main.host}
                  </Typography>
                  {main.flow && (
                    <Notice severity={main.flow.ok ? 'success' : 'error'}>
                      Поток данных MAIN → AUX: {main.flow.detail}
                    </Notice>
                  )}
                  {main.clientFlow && (
                    <Notice severity={main.clientFlow.ok ? 'success' : 'error'}>
                      Клиент → MAIN → AUX (Reality E2E): {main.clientFlow.detail}
                    </Notice>
                  )}
                </Stack>
              ))
            ) : (
              <>
                {health.flow && (
                  <Notice severity={health.flow.ok ? 'success' : 'error'}>
                    Поток данных MAIN → AUX: {health.flow.detail}
                  </Notice>
                )}
                {health.clientFlow && (
                  <Notice severity={health.clientFlow.ok ? 'success' : 'error'}>
                    Клиент → MAIN → AUX (Reality E2E): {health.clientFlow.detail}
                  </Notice>
                )}
              </>
            )}
            {health.recoveryNote && (
              <Notice severity="info">Авто-восстановление: {health.recoveryNote}</Notice>
            )}
          </Stack>
        )}
      </SectionCard>

      <SectionCard
        title="Скорость обмена MAIN ↔ AUX"
        subtitle={`Пассивный замер по счётчикам интерфейса · ${linkSpeed ? fmtDate(linkSpeed.checkedAt) : 'ожидание опроса'}`}
        action={
          <ActionButton
            variant="outlined"
            size="small"
            loading={linkSpeedLoading}
            onClick={onRefreshLinkSpeed}
            startIcon={<RefreshCw size={14} />}
            disabled={!servers.length}
          >
            Обновить
          </ActionButton>
        }
        sx={{ mb: 2 }}
      >
        {linkSpeed ? (
          linkSpeed.ok ? (
            <>
              <Grid container spacing={2} sx={{ mb: 1.5 }}>
                <Grid size={{ xs: 12, sm: 6 }}>
                  <Metric label="MAIN → AUX" value={fmtBitrate(linkSpeed.mainToAuxBps)} />
                </Grid>
                <Grid size={{ xs: 12, sm: 6 }}>
                  <Metric label="AUX → MAIN" value={fmtBitrate(linkSpeed.auxToMainBps)} />
                </Grid>
              </Grid>
              <Stack spacing={0.5}>
                {[linkSpeed.main, linkSpeed.aux]
                  .filter((sample) => !!sample)
                  .map((sample) => (
                    <Typography key={sample!.serverId} variant="caption" color="text.secondary">
                      {sample!.role} · {sample!.host}
                      {sample!.iface ? ` · ${sample!.iface}` : ''}: ↓ {fmtBitrate(sample!.rxBps)} · ↑{' '}
                      {fmtBitrate(sample!.txBps)}
                    </Typography>
                  ))}
              </Stack>
              <Notice severity="info" sx={{ mt: 1.5 }}>
                Пассивный замер: читаются счётчики интерфейса, тестовый трафик не создаётся, скорости клиентов
                не затрагиваются. Цифры включают весь трафик узла, поэтому это оценка канала, а не лимит
                тарифа.
              </Notice>
            </>
          ) : (
            <Notice severity="warning">{linkSpeed.error || 'Не удалось снять счётчики скорости.'}</Notice>
          )
        ) : (
          <Typography variant="body2" color="text.secondary">
            Замер ещё не выполнялся.
          </Typography>
        )}
      </SectionCard>

      <SectionCard
        title="Журнал доступности VPN"
        subtitle="Падения и восстановления: агент на MAIN пишет непрерывно, приложение добавляет свои проверки"
        action={
          <Typography variant="caption" color="text.secondary">
            {availabilityRows.length} записей
          </Typography>
        }
        sx={{ mb: 2 }}
      >
        {availabilityRows.length ? (
          <TableContainer>
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell>Время</TableCell>
                  <TableCell>Событие</TableCell>
                  <TableCell>Источник</TableCell>
                  <TableCell>Подробности</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {availabilityRows.map((event) => (
                  <TableRow key={event.key} hover>
                    <TableCell>{fmtDate(event.ts)}</TableCell>
                    <TableCell>
                      <Typography
                        variant="body2"
                        color={event.kind === 'up' ? 'success.main' : 'error.main'}
                        sx={{ fontWeight: 600 }}
                      >
                        {event.kind === 'up' ? '↑ VPN поднялся' : '↓ VPN упал'}
                      </Typography>
                    </TableCell>
                    <TableCell>
                      <Typography variant="caption" color="text.secondary">
                        {event.source}
                      </Typography>
                    </TableCell>
                    <TableCell>
                      <Typography variant="caption" color="text.secondary">
                        {event.message}
                      </Typography>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </TableContainer>
        ) : (
          <Typography variant="body2" color="text.secondary">
            Событий пока нет. Установите агента на MAIN — он будет вести журнал даже при закрытом приложении.
          </Typography>
        )}
      </SectionCard>

      {check ? (
        <Stack spacing={2}>
          <Notice severity={check.results.every((r) => r.ok) ? 'success' : 'warning'}>
            Вердикт диагностики: {check.verdict}
          </Notice>
          <SectionCard
            title="Результаты проверок"
            subtitle="Проверка с компьютера пользователя и по SSH с MAIN/AUX"
            action={
              <Box sx={{ color: 'text.secondary' }}>
                <Activity size={20} />
              </Box>
            }
          >
            <TableContainer>
              <Table size="small">
                <TableHead>
                  <TableRow>
                    <TableCell>Направление</TableCell>
                    <TableCell>Тип</TableCell>
                    <TableCell>RTT</TableCell>
                    <TableCell>Потери</TableCell>
                    <TableCell>Статус</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {check.results.map((result, index) => (
                    <TableRow key={index} hover>
                      <TableCell>{result.target}</TableCell>
                      <TableCell>
                        {result.kind === 'client-e2e'
                          ? 'E2E'
                          : result.kind === 'reality-handshake'
                            ? 'TLS/SNI'
                            : result.kind.toUpperCase()}
                      </TableCell>
                      <TableCell>{result.rttMs !== undefined ? `${result.rttMs} мс` : '—'}</TableCell>
                      <TableCell>{result.lossPct !== undefined ? `${result.lossPct}%` : '—'}</TableCell>
                      <TableCell>
                        <Typography
                          variant="body2"
                          color={result.skipped ? 'text.secondary' : result.ok ? 'success.main' : 'error.main'}
                        >
                          {result.skipped ? 'Не выполнялось' : result.ok ? 'Успешно' : 'Ошибка'}
                        </Typography>
                        <Typography variant="caption" color="text.secondary">
                          {result.detail}
                        </Typography>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </TableContainer>
          </SectionCard>
        </Stack>
      ) : (
        <EmptyState
          icon={<Activity size={26} />}
          title="Проверка ещё не выполнялась"
          text="Кнопка запускает ICMP, TCP и явные SSH-проверки. Порт SSH не опрашивается в фоне, чтобы не провоцировать fail2ban."
          action={
            <ActionButton
              variant="contained"
              action="connectivity"
              onClick={onCheck}
              startIcon={<RefreshCw size={15} />}
              disabled={!servers.length}
            >
              Запустить проверку
            </ActionButton>
          }
        />
      )}

      {coverAuto?.installed && (
        <SectionCard
          title="История замен SNI / cover target"
          subtitle={`Агент на MAIN · v${coverAuto.agentVersion || '?'} · ${coverAuto.active ? 'активен' : 'остановлен'} · обновляется автоматически`}
          action={
            <ActionButton
              variant="outlined"
              size="small"
              action="cover-auto-refresh"
              onClick={onRefreshCoverAuto}
              startIcon={<RefreshCw size={14} />}
            >
              Обновить
            </ActionButton>
          }
          sx={{ mt: 2 }}
        >
          <Stack spacing={3}>
            <Box>
              <Typography variant="subtitle2">Cover target на MAIN</Typography>
              <Typography variant="caption" color="text.secondary" component="div" sx={{ mb: 1 }}>
                Сейчас: {coverAuto.currentTarget || '—'} · исходный: {coverAuto.originalTarget || '—'}
              </Typography>
              <CoverHistoryTable
                events={mainCoverEvents}
                empty="Замен cover target на MAIN пока не было."
              />
            </Box>
            <Box>
              <Typography variant="subtitle2">SNI на AUX (связка MAIN → AUX)</Typography>
              <Typography variant="caption" color="text.secondary" component="div" sx={{ mb: 1 }}>
                Сейчас: {coverAuto.currentAuxSni || '—'} · исходный: {coverAuto.originalAuxSni || '—'}
              </Typography>
              <CoverHistoryTable
                events={auxCoverEvents}
                empty="Замен SNI на AUX пока не было."
              />
            </Box>
          </Stack>
        </SectionCard>
      )}

      <Notice severity="info" sx={{ mt: 2 }}>
        Сквозная E2E-проверка выполняется на MAIN с сохранёнными ключами клиента: она подтверждает
        Reality-аутентификацию и выход через AUX, но не проверяет локальный клиент и сеть пользователя.
      </Notice>
    </>
  );
}

const COVER_HISTORY_PAGE_SIZE = 10;

function CoverHistoryTable({ events, empty }: { events: CoverAutoEvent[]; empty: string }) {
  const [page, setPage] = useState(0);
  useEffect(() => {
    setPage((current) => {
      const maxPage = Math.max(0, Math.ceil(events.length / COVER_HISTORY_PAGE_SIZE) - 1);
      return Math.min(current, maxPage);
    });
  }, [events.length]);
  if (!events.length) {
    return (
      <Typography variant="body2" color="text.secondary">
        {empty}
      </Typography>
    );
  }
  const pageCount = Math.ceil(events.length / COVER_HISTORY_PAGE_SIZE);
  const safePage = Math.min(page, pageCount - 1);
  const start = safePage * COVER_HISTORY_PAGE_SIZE;
  const visibleEvents = events.slice(start, start + COVER_HISTORY_PAGE_SIZE);
  return (
    <>
      <TableContainer>
        <Table size="small">
          <TableHead>
            <TableRow>
              <TableCell>Время</TableCell>
              <TableCell>Было</TableCell>
              <TableCell>Стало</TableCell>
              <TableCell>Результат</TableCell>
              <TableCell>Причина</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {visibleEvents.map((event, index) => (
              <TableRow key={`${event.ts}-${event.action}-${start + index}`} hover>
                <TableCell>{fmtDate(event.ts)}</TableCell>
                <TableCell>{event.from || '—'}</TableCell>
                <TableCell>{event.to || '—'}</TableCell>
                <TableCell>
                  {event.action === 'rollback'
                    ? 'откат'
                    : event.action === 'switch'
                      ? 'замена'
                      : event.action === 'result'
                        ? event.ok
                          ? 'восстановлено'
                          : 'не помогло'
                        : 'пропуск'}
                </TableCell>
                <TableCell>
                  <Typography variant="caption" color="text.secondary">
                    {event.reason}
                  </Typography>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </TableContainer>
      <Stack
        direction="row"
        spacing={1.5}
        useFlexGap
        sx={{ alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', mt: 1.5 }}
      >
        <Typography variant="caption" color="text.secondary">
          Показаны {start + 1}–{Math.min(start + COVER_HISTORY_PAGE_SIZE, events.length)} из {events.length}
          {pageCount > 1 ? ` · страница ${safePage + 1} из ${pageCount}` : ''}
        </Typography>
        {pageCount > 1 && (
          <Stack direction="row" spacing={0.5} sx={{ alignItems: 'center' }}>
            <Button
              size="small"
              variant="text"
              startIcon={<ChevronLeft size={14} />}
              disabled={safePage === 0}
              onClick={() => setPage(safePage - 1)}
            >
              Назад
            </Button>
            <Button
              size="small"
              variant="text"
              endIcon={<ChevronRight size={14} />}
              disabled={safePage >= pageCount - 1}
              onClick={() => setPage(safePage + 1)}
            >
              Вперёд
            </Button>
          </Stack>
        )}
      </Stack>
    </>
  );
}

function Metric({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <Paper sx={{ p: 2 }}>
      <Typography variant="body2" color="text.secondary">
        {label}
      </Typography>
      <Typography variant="h6">{value}</Typography>
    </Paper>
  );
}

function fmtGb(value?: number) {
  return value === undefined ? '—' : `${value.toLocaleString('ru-RU', { maximumFractionDigits: 1 })} ГБ`;
}
