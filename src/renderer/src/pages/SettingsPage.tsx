import React, { useEffect, useState } from 'react';
import {
  Accordion,
  AccordionDetails,
  AccordionSummary,
  Box,
  Button,
  Grid,
  Stack,
  TextField,
  Typography,
} from '@mui/material';
import {
  Activity,
  AlertTriangle,
  ChevronDown,
  Download,
  EyeOff,
  FileKey2,
  FileText,
  Info,
  MonitorCog,
  RefreshCw,
  RotateCcw,
  Save,
  Server,
  ShieldCheck,
  Trash2,
  Zap,
} from 'lucide-react';
import type { AppSettings, CoverAutoStatus, RemoteStateInfo } from '@shared/types';
import { useAppStore } from '../store/useAppStore';
import { ActionButton, Field, Modal, Notice, PageHeading, SectionCard, ToggleRow } from '../ui';
import { errorText, fmtDate } from '../format';

export function SettingsPage({
  settings,
  coverAuto,
  onInstallCoverAuto,
  onUninstallCoverAuto,
  onTestCoverSwitch,
  onRollbackCoverTarget,
  onSave,
  onRefresh,
  onBackupImported,
}: {
  settings: AppSettings;
  coverAuto: CoverAutoStatus | null;
  onInstallCoverAuto: (intervalSec: number, autoFailoverAux?: boolean) => void | Promise<void>;
  onUninstallCoverAuto: () => void | Promise<void>;
  onTestCoverSwitch: () => void;
  onRollbackCoverTarget: () => void;
  onSave: (settings: AppSettings) => void;
  onRefresh: () => Promise<void>;
  onBackupImported: () => Promise<void>;
}) {
  const [form, setForm] = useState(settings);
  const [remoteState, setRemoteState] = useState<RemoteStateInfo | null>(null);
  const [backupMode, setBackupMode] = useState<'export' | 'import' | null>(null);
  const [backupPassphrase, setBackupPassphrase] = useState('');
  const [backupPassphrase2, setBackupPassphrase2] = useState('');
  const [backupNoPassword, setBackupNoPassword] = useState(false);
  const [backupBusy, setBackupBusy] = useState(false);
  const [stateBusy, setStateBusy] = useState(false);
  const [saving, setSaving] = useState(false);
  useEffect(() => setForm(settings), [settings]);

  async function saveSettings() {
    setSaving(true);
    useAppStore.getState().setBusy(true);
    try {
      await onSave(form);
    } finally {
      setSaving(false);
      useAppStore.getState().setBusy(false);
    }
  }

  async function saveState() {
    setStateBusy(true);
    useAppStore.getState().setBusy(true);
    try {
      await window.cascade.state.saveToMain();
      useAppStore.getState().notify('success', 'Зашифрованная копия состояния сохранена на MAIN.');
      setRemoteState(await window.cascade.state.inspectOnMain());
    } catch (e) {
      useAppStore.getState().notify('error', errorText(e));
    } finally {
      setStateBusy(false);
      useAppStore.getState().setBusy(false);
    }
  }
  async function checkState() {
    setStateBusy(true);
    useAppStore.getState().setBusy(true);
    try {
      setRemoteState(await window.cascade.state.inspectOnMain());
    } catch (e) {
      useAppStore.getState().notify('error', errorText(e));
    } finally {
      setStateBusy(false);
      useAppStore.getState().setBusy(false);
    }
  }
  async function restoreState() {
    if (!window.confirm('Восстановить состояние с MAIN? Текущие локальные данные и секреты будут заменены.'))
      return;
    setStateBusy(true);
    useAppStore.getState().setBusy(true);
    try {
      await window.cascade.state.restoreFromMain();
      await onRefresh();
      useAppStore.getState().notify('success', 'Состояние восстановлено с MAIN.');
    } catch (e) {
      useAppStore.getState().notify('error', errorText(e));
    } finally {
      setStateBusy(false);
      useAppStore.getState().setBusy(false);
    }
  }
  function openBackup(mode: 'export' | 'import') {
    setBackupMode(mode);
    setBackupPassphrase('');
    setBackupPassphrase2('');
    setBackupNoPassword(false);
  }
  async function runBackup() {
    if (!backupMode) return;
    const notify = useAppStore.getState().notify;
    if (backupMode === 'export' && !backupNoPassword) {
      if (backupPassphrase.length < 8)
        return notify('warning', 'Парольная фраза должна быть не короче 8 символов.');
      if (backupPassphrase !== backupPassphrase2) return notify('warning', 'Парольные фразы не совпадают.');
    }
    if (
      backupMode === 'export' &&
      backupNoPassword &&
      !window.confirm(
        'Копия будет содержать пароли SSH, клиентские и AUX-ключи, данные панели в открытом виде. Храните её только на защищённом носителе. Продолжить?',
      )
    )
      return;
    if (
      backupMode === 'import' &&
      !window.confirm('Импорт заменит все локальные данные, серверы, каскады и секреты. Продолжить?')
    )
      return;
    setBackupBusy(true);
    useAppStore.getState().setBusy(true);
    try {
      if (backupMode === 'export') {
        const result = await window.cascade.backup.export(backupNoPassword ? '' : backupPassphrase);
        if (!result.canceled) {
          notify(
            result.encrypted ? 'success' : 'warning',
            `${result.encrypted ? 'Зашифрованная' : 'Незашифрованная'} резервная копия сохранена: ${result.path}`,
          );
          setBackupMode(null);
        }
      } else {
        const result = await window.cascade.backup.import(backupPassphrase);
        if (!result.canceled) {
          setBackupMode(null);
          await onBackupImported();
          notify(
            'success',
            `Восстановлено: профилей ${result.profiles}, серверов ${result.servers}, каскадов ${result.cascades}.`,
          );
        }
      }
    } catch (error) {
      notify('error', errorText(error));
    } finally {
      setBackupBusy(false);
      useAppStore.getState().setBusy(false);
    }
  }

  return (
    <>
      <PageHeading
        eyebrow="Параметры приложения"
        title="Настройки"
        description="Предпочтения интерфейса и мониторинга."
        actions={
          <ActionButton
            variant="contained"
            loading={saving}
            startIcon={<Save size={15} />}
            onClick={() => void saveSettings()}
          >
            Сохранить настройки
          </ActionButton>
        }
      />

      <Grid container spacing={2} sx={{ alignItems: 'flex-start' }}>
        <Grid size={{ xs: 12, md: 6 }}>
          <Stack spacing={2}>
            <SectionCard
              title="Интерфейс"
              subtitle="Внешний вид и язык приложения"
              action={
                <Box sx={{ color: 'text.secondary' }}>
                  <MonitorCog size={20} />
                </Box>
              }
            >
              <SettingRow label="Тема" caption="Светлая или тёмная палитра">
                <TextField
                  select
                  size="small"
                  value={form.theme}
                  onChange={(e) => setForm({ ...form, theme: e.target.value as AppSettings['theme'] })}
                  slotProps={{ select: { native: true } }}
                  sx={{ width: 150 }}
                >
                  <option value="dark">Тёмная</option>
                  <option value="light">Светлая</option>
                </TextField>
              </SettingRow>
              <SettingRow
                label="Язык"
                caption="Сейчас доступен русский интерфейс; английская локализация запланирована"
              >
                <TextField
                  select
                  size="small"
                  value="ru"
                  disabled
                  slotProps={{ select: { native: true } }}
                  sx={{ width: 150 }}
                >
                  <option value="ru">Русский</option>
                  <option value="en" disabled>
                    English (позже)
                  </option>
                </TextField>
              </SettingRow>
            </SectionCard>
            <SectionCard
              title="Локальная резервная копия"
              subtitle="Полное состояние и секреты в одном файле, защищённом парольной фразой"
              action={
                <Box sx={{ color: 'text.secondary' }}>
                  <FileKey2 size={20} />
                </Box>
              }
            >
              <Stack spacing={1.25} sx={{ mb: 2 }}>
                <PrivacyLine
                  icon={<ShieldCheck size={16} />}
                  text="AES-256-GCM, ключ выводится из парольной фразы через scrypt. Файл можно хранить вне этого компьютера и вне MAIN."
                />
                <PrivacyLine
                  icon={<FileKey2 size={16} />}
                  text="В копию входят серверы, host key, каскады, настройки, клиентские и AUX-ключи, данные панели."
                />
                <PrivacyLine
                  icon={<AlertTriangle size={16} />}
                  text="Без парольной фразы файл не восстановить. Импорт заменяет текущие локальные данные."
                />
              </Stack>
              <Stack direction="row" spacing={1} useFlexGap sx={{ flexWrap: 'wrap' }}>
                <Button
                  variant="outlined"
                  size="small"
                  startIcon={<Download size={14} />}
                  onClick={() => openBackup('export')}
                >
                  Экспортировать копию
                </Button>
                <Button
                  variant="outlined"
                  size="small"
                  startIcon={<RotateCcw size={14} />}
                  onClick={() => openBackup('import')}
                >
                  Импортировать копию
                </Button>
              </Stack>
              <Accordion
                disableGutters
                elevation={0}
                sx={{ mt: 2, bgcolor: 'transparent', '&:before': { display: 'none' } }}
              >
                <AccordionSummary
                  expandIcon={<ChevronDown size={18} />}
                  sx={{ px: 0, minHeight: 0, '& .MuiAccordionSummary-content': { my: 0.5 } }}
                >
                  <Typography variant="body2" sx={{ fontWeight: 600 }}>
                    Подробнее о хранении данных
                  </Typography>
                </AccordionSummary>
                <AccordionDetails sx={{ px: 0, pt: 0 }}>
                  <Stack spacing={1.25}>
                    <PrivacyLine
                      icon={<ShieldCheck size={16} />}
                      text="Асинхронный safeStorage; без защищённого хранилища пароль остаётся только в сессии"
                    />
                    <PrivacyLine icon={<FileKey2 size={16} />} text="Секреты не доступны renderer-процессу" />
                    <PrivacyLine icon={<FileText size={16} />} text="SQLite: серверы, события и метрики" />
                    <PrivacyLine
                      icon={<EyeOff size={16} />}
                      text="Логи маскируют пароли, UUID, токены и VLESS-ссылки"
                    />
                  </Stack>
                </AccordionDetails>
              </Accordion>
            </SectionCard>
          </Stack>
        </Grid>

        <Grid size={{ xs: 12, md: 6 }}>
          <SectionCard
            title="Мониторинг"
            subtitle="Периодическая проверка узлов и сквозного канала клиент → MAIN → AUX"
            action={
              <Box sx={{ color: 'text.secondary' }}>
                <Activity size={20} />
              </Box>
            }
          >
            <ToggleRow
              title="Включить фоновый мониторинг"
              checked={form.monitoringEnabled}
              onChange={(v) => setForm({ ...form, monitoringEnabled: v })}
            />
            <SettingRow label="Интервал мониторинга" caption="От 15 до 600 секунд">
              <Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}>
                <TextField
                  type="number"
                  size="small"
                  slotProps={{ htmlInput: { min: 15, max: 600 } }}
                  value={form.monitorIntervalSec}
                  onChange={(e) => setForm({ ...form, monitorIntervalSec: Number(e.target.value) })}
                  sx={{ width: 100 }}
                />
                <Typography variant="body2" color="text.secondary">
                  сек
                </Typography>
              </Stack>
            </SettingRow>
            <ToggleRow
              title="Автоматически менять cover target"
              checked={form.autoCoverTarget ?? false}
              onChange={(v) => setForm({ ...form, autoCoverTarget: v })}
            />
            <Typography variant="caption" color="text.secondary" component="div" sx={{ mb: 1.5 }}>
              Если маскировочный домен недоступен хотя бы на одном активном MAIN, приложение подберёт домен, который
              проходит проверку со всех MAIN, и применит его на всех MAIN. Если недоступен SNI связки MAIN → AUX,
              обновятся inbound AUX и outbound aux на всех MAIN. SNI, ключи и ссылки клиентов не меняются. При
              установке или автообновлении агента эта опция отключается: заменой тогда занимается агент, и два
              механизма не должны работать одновременно.
            </Typography>
            <ToggleRow
              title="Переключаться на резервный AUX при падении активного"
              checked={form.autoFailoverAux ?? false}
              onChange={(v) => setForm({ ...form, autoFailoverAux: v })}
              disabled={!form.autoCoverTarget && !form.serverSideCoverAuto}
            />
            <Typography variant="caption" color="text.secondary" component="div" sx={{ mb: 1.5 }}>
              Если активный AUX недоступен и автоподбор SNI не восстановил связку MAIN → AUX, выполняется
              автоматическое переключение на сервер с ролью «Резервный AUX» и подтверждённым SSH host key; новый AUX
              проходит Stage 1, проверку реального прохода данных и Stage 3, клиентские ключи, UUID, shortId и ссылки
              не меняются. В режиме приложения переключение работает, пока приложение открыто и включён фоновый
              мониторинг, а также включена автоматическая смена cover target. В серверном режиме переключение выполняет
              агент на MAIN без открытого приложения; для этого при установке или обновлении агента резервные AUX
              заранее подготавливаются, а изменение настройки синхронизирует конфиг агента. Второй AUX необязателен:
              если сервера с ролью «Резервный AUX» нет, агент и замена cover target/SNI продолжат работать с одним AUX.
              В режиме нескольких MAIN автоматическое переключение резервного AUX отключается: агенты на всех MAIN
              синхронизируют cover target и SNI AUX, но замена AUX выполняется после отключения параллельных MAIN.
            </Typography>
            <ActionRow
              label="Агент на сервере"
              caption={
                coverAuto?.active
                  ? `v${coverAuto.agentVersion || '?'} · работает без приложения · target ${coverAuto.currentTarget || '—'} (исх. ${coverAuto.originalTarget || '—'}) · AUX SNI ${coverAuto.currentAuxSni || '—'} (исх. ${coverAuto.originalAuxSni || '—'})`
                  : 'Установите агента, чтобы замена работала при закрытом приложении'
              }
            >
              {coverAuto?.active ? (
                <Stack direction="row" spacing={1} sx={{ flexWrap: 'wrap', gap: 1 }}>
                  <ActionButton
                    variant="outlined"
                    size="small"
                    action="cover-auto-install"
                    startIcon={<Download size={14} />}
                    onClick={() => {
                      setForm({ ...form, serverSideCoverAuto: true, autoCoverTarget: false });
                      void onInstallCoverAuto(form.monitorIntervalSec, form.autoFailoverAux ?? false);
                    }}
                  >
                    Обновить
                  </ActionButton>
                  <ActionButton
                    variant="outlined"
                    size="small"
                    action="cover-auto-uninstall"
                    startIcon={<Trash2 size={14} />}
                    onClick={() => {
                      setForm({ ...form, serverSideCoverAuto: false });
                      onUninstallCoverAuto();
                    }}
                  >
                    Удалить
                  </ActionButton>
                </Stack>
              ) : (
                <ActionButton
                  variant="outlined"
                  size="small"
                  action="cover-auto-install"
                  startIcon={<Download size={14} />}
                  onClick={() => {
                    setForm({ ...form, serverSideCoverAuto: true, autoCoverTarget: false });
                    void onInstallCoverAuto(form.monitorIntervalSec, form.autoFailoverAux ?? false);
                  }}
                >
                  Установить агент
                </ActionButton>
              )}
            </ActionRow>
            <ActionRow
              label="Проверка вручную"
              caption="Тестовая замена выберет первый доступный домен из списка и выполнит E2E. Откат вернёт исходный clientSni; если он недоступен, соединение прервётся до следующей авто-замены."
            >
              <Stack direction="row" spacing={1} sx={{ flexWrap: 'wrap', gap: 1 }}>
                <ActionButton
                  variant="outlined"
                  size="small"
                  action="cover-auto-test"
                  startIcon={<Zap size={14} />}
                  onClick={onTestCoverSwitch}
                >
                  Тестовая замена
                </ActionButton>
                <ActionButton
                  variant="outlined"
                  size="small"
                  action="cover-auto-rollback"
                  startIcon={<RotateCcw size={14} />}
                  onClick={onRollbackCoverTarget}
                >
                  Откат к исходному
                </ActionButton>
              </Stack>
            </ActionRow>
            <ToggleRow
              title="Запускать свёрнутым в трей"
              checked={form.startMinimized}
              onChange={(v) => setForm({ ...form, startMinimized: v })}
              disabled
            />
            <ToggleRow
              title="Автозапуск вместе с системой"
              checked={form.autoStart}
              onChange={(v) => setForm({ ...form, autoStart: v })}
              disabled
            />
          </SectionCard>
        </Grid>

        <Grid size={{ xs: 12 }}>
          <SectionCard
            title="Перенос состояния"
            subtitle="Зашифрованная копия на MAIN доступна с любого ПК после ввода root-пароля"
            action={
              <Box sx={{ color: 'text.secondary' }}>
                <Server size={20} />
              </Box>
            }
          >
            <Grid container spacing={1.5} sx={{ mb: 2 }}>
              <Grid size={{ xs: 12, md: 4 }}>
                <PrivacyLine
                  icon={<ShieldCheck size={16} />}
                  text="Файл лежит в /root/.cascade-manager с правами 600 и шифруется root-паролем MAIN (scrypt + AES-GCM)"
                />
              </Grid>
              <Grid size={{ xs: 12, md: 4 }}>
                <PrivacyLine
                  icon={<FileKey2 size={16} />}
                  text="В копию входят серверы, host key, этапы, ключи, данные панели и клиенты"
                />
              </Grid>
              <Grid size={{ xs: 12, md: 4 }}>
                <PrivacyLine
                  icon={<EyeOff size={16} />}
                  text="При смене root-пароля MAIN сохранённую копию нужно записать заново"
                />
              </Grid>
            </Grid>
            <Stack direction="row" spacing={1} useFlexGap sx={{ flexWrap: 'wrap' }}>
              <ActionButton
                variant="outlined"
                size="small"
                loading={stateBusy}
                startIcon={<Save size={14} />}
                onClick={() => void saveState()}
              >
                Сохранить на MAIN
              </ActionButton>
              <ActionButton
                variant="outlined"
                size="small"
                loading={stateBusy}
                startIcon={<RefreshCw size={14} />}
                onClick={() => void checkState()}
              >
                Проверить копию
              </ActionButton>
              <ActionButton
                variant="contained"
                size="small"
                loading={stateBusy}
                startIcon={<Download size={14} />}
                onClick={() => void restoreState()}
                disabled={remoteState?.available !== true}
              >
                Загрузить с MAIN
              </ActionButton>
            </Stack>
            {remoteState && (
              <Stack
                direction="row"
                spacing={0.75}
                sx={{ alignItems: 'center', mt: 1.5, color: 'text.secondary' }}
              >
                <Info size={15} />
                <Typography variant="caption">
                  {remoteState.available
                    ? `Копия найдена: ${fmtDate(remoteState.createdAt)}.`
                    : 'На MAIN нет сохранённой копии состояния.'}
                </Typography>
              </Stack>
            )}
          </SectionCard>
        </Grid>
      </Grid>

      {backupMode && (
        <Modal
          title={backupMode === 'export' ? 'Экспорт резервной копии' : 'Импорт резервной копии'}
          subtitle={
            backupMode === 'export'
              ? 'Зашифрованная копия требует парольную фразу; копия без пароля содержит секреты открыто.'
              : 'Для зашифрованной копии введите парольную фразу. Для копии без пароля оставьте поле пустым.'
          }
          onClose={() => setBackupMode(null)}
        >
          <Stack spacing={2}>
            {backupMode === 'export' && (
              <ToggleRow
                title="Без пароля (незашифрованная копия)"
                checked={backupNoPassword}
                onChange={setBackupNoPassword}
                danger
              />
            )}
            {(backupMode === 'import' || !backupNoPassword) && (
              <Field
                label={
                  backupMode === 'import' ? 'Парольная фраза (если копия зашифрована)' : 'Парольная фраза'
                }
                type="password"
                autoFocus
                value={backupPassphrase}
                onChange={(e) => setBackupPassphrase(e.target.value)}
                autoComplete="new-password"
              />
            )}
            {backupMode === 'export' && !backupNoPassword && (
              <Field
                label="Повторите парольную фразу"
                type="password"
                value={backupPassphrase2}
                onChange={(e) => setBackupPassphrase2(e.target.value)}
                autoComplete="new-password"
              />
            )}
            {backupMode === 'export' && backupNoPassword ? (
              <Notice severity="warning">
                Файл будет содержать пароли SSH, ключи клиентов и AUX, данные панели в открытом виде. Любой,
                кто получит файл, получит полный доступ к каскаду.
              </Notice>
            ) : (
              <Notice severity="info">
                Минимум 8 символов. Импорт полностью заменит локальные данные и секреты; при ошибке приложение
                попытается восстановить предыдущее состояние.
              </Notice>
            )}
            <Stack direction="row" spacing={1} sx={{ justifyContent: 'flex-end' }}>
              <Button variant="outlined" onClick={() => setBackupMode(null)} disabled={backupBusy}>
                Отмена
              </Button>
              <ActionButton
                variant="contained"
                loading={backupBusy}
                startIcon={backupMode === 'export' ? <Download size={15} /> : <RotateCcw size={15} />}
                onClick={() => void runBackup()}
                disabled={backupMode === 'export' && !backupNoPassword && !backupPassphrase}
              >
                {backupMode === 'export'
                  ? backupNoPassword
                    ? 'Сохранить без пароля'
                    : 'Сохранить копию'
                  : 'Восстановить'}
              </ActionButton>
            </Stack>
          </Stack>
        </Modal>
      )}
    </>
  );
}

function SettingRow({
  label,
  caption,
  children,
}: {
  label: string;
  caption: string;
  children: React.ReactNode;
}) {
  return (
    <Stack
      direction={{ xs: 'column', sm: 'row' }}
      spacing={1.5}
      sx={{
        alignItems: { xs: 'flex-start', sm: 'center' },
        justifyContent: 'space-between',
        py: 1.5,
        borderBottom: 1,
        borderColor: 'divider',
        '&:last-of-type': { borderBottom: 0 },
      }}
    >
      <Box sx={{ minWidth: 0 }}>
        <Typography variant="body2" sx={{ fontWeight: 600 }}>
          {label}
        </Typography>
        <Typography variant="caption" color="text.secondary">
          {caption}
        </Typography>
      </Box>
      <Box sx={{ flexShrink: 0 }}>{children}</Box>
    </Stack>
  );
}

function ActionRow({
  label,
  caption,
  children,
}: {
  label: string;
  caption: string;
  children: React.ReactNode;
}) {
  return (
    <Stack spacing={1.25} sx={{ py: 1.5, borderBottom: 1, borderColor: 'divider' }}>
      <Box>
        <Typography variant="body2" sx={{ fontWeight: 600 }}>
          {label}
        </Typography>
        <Typography variant="caption" color="text.secondary">
          {caption}
        </Typography>
      </Box>
      <Box>{children}</Box>
    </Stack>
  );
}

function PrivacyLine({ icon, text }: { icon: React.ReactNode; text: string }) {
  return (
    <Stack direction="row" spacing={1} sx={{ alignItems: 'flex-start' }}>
      <Box sx={{ color: 'success.main', display: 'flex', mt: 0.25 }}>{icon}</Box>
      <Typography variant="body2" color="text.secondary">
        {text}
      </Typography>
    </Stack>
  );
}
