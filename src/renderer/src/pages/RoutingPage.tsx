import React, { useEffect, useState } from 'react';
import { Box, Button, Chip, Grid, Paper, Stack, TextField, Typography } from '@mui/material';
import { Copy, FileCode2, Globe2, ListChecks, Save, Search, ShieldCheck } from 'lucide-react';
import type { CascadeSettings, ServerRecord } from '@shared/types';
import { DEFAULT_CASCADE_SETTINGS } from '@shared/types';
import { useAppStore } from '../store/useAppStore';
import { ActionButton, Modal, Notice, PageHeading, SectionCard, Toggle } from '../ui';
import { errorText } from '../format';

export function RoutingPage({ cascade, servers, onSave }: { cascade: ReturnType<typeof useAppStore.getState>['cascade']; servers: ServerRecord[]; onSave: (settings: CascadeSettings, main: string, aux: string) => Promise<unknown> }) {
  const [settings, setSettings] = useState<CascadeSettings>(cascade?.settings ?? { ...DEFAULT_CASCADE_SETTINGS });
  const [domain, setDomain] = useState('example.com');
  const [explanation, setExplanation] = useState<{ route: 'direct' | 'aux' | 'blocked'; reason: string } | null>(null);
  const [preview, setPreview] = useState('');
  const [showPreview, setShowPreview] = useState(false);
  const [previewBusy, setPreviewBusy] = useState(false);
  const [domainBusy, setDomainBusy] = useState(false);

  useEffect(() => { if (cascade) setSettings(cascade.settings); }, [cascade]);

  async function buildPreview() {
    setPreviewBusy(true);
    useAppStore.getState().setBusy(true);
    try { const result = await window.cascade.routing.build(settings); setPreview(result.json); setShowPreview(true); }
    catch (e) { useAppStore.getState().notify('error', errorText(e)); }
    finally { setPreviewBusy(false); useAppStore.getState().setBusy(false); }
  }
  async function checkDomain() {
    setDomainBusy(true);
    useAppStore.getState().setBusy(true);
    try { setExplanation(await window.cascade.routing.explain(domain, settings)); }
    catch (e) { setExplanation({ route: 'blocked', reason: errorText(e) }); }
    finally { setDomainBusy(false); useAppStore.getState().setBusy(false); }
  }

  const save = () => void onSave(settings, cascade?.mainServerId ?? servers.find((s) => s.role === 'main')?.id ?? '', cascade?.auxServerId ?? servers.find((s) => s.role === 'aux')?.id ?? '');

  return <>
    <PageHeading eyebrow="Политики выхода" title="Маршрутизация" description="Редактор правил Xray. Сохранение меняет желаемые настройки каскада; применение к MAIN выполняется отдельным запуском Stage 3."
      actions={<ActionButton variant="contained" action="cascade-save" startIcon={<Save size={15} />} onClick={save} disabled={!cascade}>Сохранить</ActionButton>} />
    <Notice severity="info" sx={{ mb: 2 }}>После изменения правил нажмите «Сохранить», затем откройте «Мастер каскада» и повторно запустите Stage 3. До этого работающий Xray на MAIN использует предыдущую применённую конфигурацию.</Notice>

    <Grid container spacing={2}>
      <Grid size={{ xs: 12, lg: 8 }}>
        <Stack spacing={1.5}>
          <RuleCard index="01" title="Приватные сети" pill={<Chip size="small" variant="outlined" color="error" label="BLOCKED" />}>
            <Typography variant="body2" color="text.secondary">geoip:private блокируется до пользовательских правил.</Typography>
          </RuleCard>
          <RuleCard index="02" title="BitTorrent" pill={<Toggle checked={settings.blockBittorrent} onChange={(v) => setSettings({ ...settings, blockBittorrent: v })} />}>
            <Typography variant="body2" color="text.secondary">Блокировка протокола BitTorrent.</Typography>
          </RuleCard>
          <RuleCard index="03" title="Всегда через AUX" pill={<Chip size="small" variant="outlined" color="info" label="AUX" />}>
            <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>Выполняется перед правилом российских доменов.</Typography>
            <TextField fullWidth size="small" multiline minRows={3} value={settings.forceAuxDomains.join('\n')} onChange={(e) => setSettings({ ...settings, forceAuxDomains: e.target.value.split('\n').map((s) => s.trim()).filter(Boolean) })} placeholder="domain.ru" />
          </RuleCard>
          <RuleCard index="04" title="Российские ресурсы" pill={<Chip size="small" variant="outlined" color="success" label="DIRECT" />}>
            <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>.ru · .su · .рф · пользовательский allow-list · geoip:ru</Typography>
            <TextField fullWidth size="small" multiline minRows={4} value={settings.forceDirectDomains.join('\n')} onChange={(e) => setSettings({ ...settings, forceDirectDomains: e.target.value.split('\n').map((s) => s.trim()).filter(Boolean) })} placeholder="vk.com\nyandex.net" />
            <Stack direction="row" spacing={1} sx={{alignItems: 'center',  mt: 1 }}>
              <Toggle checked={settings.useGeoTags} onChange={(v) => setSettings({ ...settings, useGeoTags: v })} />
              <Typography variant="caption" color="text.secondary">Использовать geoip:ru (если geo-файлы доступны)</Typography>
            </Stack>
          </RuleCard>
          <RuleCard index="05" title="Всё остальное" pill={<Chip size="small" variant="outlined" color="info" label="AUX" />}>
            <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>Явное последнее правило tcp,udp → aux. Fallback на MAIN выключен.</Typography>
            <Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}>
              <Toggle checked={false} onChange={() => {}} danger disabled />
              <Typography variant="caption" color="text.secondary">Разрешить fallback на MAIN (не рекомендуется)</Typography>
            </Stack>
          </RuleCard>
          <Stack direction="row" spacing={1} useFlexGap sx={{ flexWrap: 'wrap' }}>
            <ActionButton variant="outlined" loading={previewBusy} startIcon={<FileCode2 size={15} />} onClick={() => void buildPreview()}>Предпросмотр JSON</ActionButton>
            <ActionButton variant="contained" action="cascade-save" startIcon={<Save size={15} />} onClick={save} disabled={!cascade}>Сохранить правила</ActionButton>
          </Stack>
        </Stack>
      </Grid>

      <Grid size={{ xs: 12, lg: 4 }}>
        <Stack spacing={2}>
          <SectionCard title="Проверить домен" subtitle="Локальная эмуляция правил" action={<Box sx={{ color: 'text.secondary' }}><Globe2 size={20} /></Box>}>
            <Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}>
              <TextField size="small" sx={{ flex: 1 }} value={domain} onChange={(e) => setDomain(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && void checkDomain()} placeholder="example.com" />
              <ActionButton variant="contained" size="small" loading={domainBusy} startIcon={<Search size={14} />} onClick={() => void checkDomain()}>Проверить</ActionButton>
            </Stack>
            {explanation && <Paper variant="outlined" sx={{ mt: 1.5, p: 1.5, borderColor: explanation.route === 'direct' ? 'success.main' : explanation.route === 'aux' ? 'info.main' : 'error.main' }}>
              <Typography variant="subtitle2" color={explanation.route === 'direct' ? 'success.main' : explanation.route === 'aux' ? 'info.main' : 'error.main'}>{explanation.route.toUpperCase()}</Typography>
              <Typography variant="caption" color="text.secondary">{explanation.reason}</Typography>
            </Paper>}
          </SectionCard>
          <SectionCard title="Порядок правил" subtitle="Сверху вниз, первое совпадение" action={<Box sx={{ color: 'text.secondary' }}><ListChecks size={20} /></Box>}>
            <Stack direction="row" spacing={0.5} useFlexGap sx={{ flexWrap: 'wrap' }}>
              {['api →', 'private →', ...(settings.blockBittorrent ? ['bittorrent →'] : []), 'force AUX →', 'RU direct →', 'geoip:ru →', 'tcp,udp → aux'].map((label, index) => (
                <Chip key={label} size="small" variant={index === 6 ? 'filled' : 'outlined'} color={index === 6 ? 'info' : 'default'} label={label} sx={{ fontFamily: 'monospace' }} />
              ))}
            </Stack>
          </SectionCard>
          <Notice severity="success" icon={false}><Stack direction="row" spacing={1}><ShieldCheck size={16} /><span>domainStrategy: IPIfNonMatch. IPv6 зафиксирован на UseIPv4 в outbound-конфигурации.</span></Stack></Notice>
        </Stack>
      </Grid>
    </Grid>

    {showPreview && <Modal title="Сгенерированный routing JSON" subtitle="Это локальный preview. Изменения ещё не отправлялись в 3x-ui." onClose={() => setShowPreview(false)}>
      <Paper variant="outlined" component="pre" sx={{ p: 2, maxHeight: '55vh', overflow: 'auto', fontSize: 12, fontFamily: 'monospace', whiteSpace: 'pre-wrap' }}>{preview}</Paper>
      <Stack direction="row" spacing={1} sx={{justifyContent: 'flex-end',  mt: 2 }}>
        <Button variant="outlined" startIcon={<Copy size={16} />} onClick={() => void navigator.clipboard.writeText(preview)}>Копировать JSON</Button>
        <Button variant="contained" onClick={() => setShowPreview(false)}>Закрыть</Button>
      </Stack>
    </Modal>}
  </>;
}

function RuleCard({ index, title, pill, children }: { index: string; title: string; pill: React.ReactNode; children: React.ReactNode }) {
  return <Paper sx={{ p: 2 }}>
    <Stack direction="row" spacing={1.5} sx={{ alignItems: 'flex-start' }}>
      <Box sx={{ width: 30, height: 30, borderRadius: '50%', display: 'grid', placeItems: 'center', flexShrink: 0, bgcolor: 'action.hover', typography: 'caption', fontWeight: 700 }}>{index}</Box>
      <Box sx={{ flex: 1, minWidth: 0 }}>
        <Stack direction="row" spacing={1} sx={{alignItems: 'center', justifyContent: 'space-between',  mb: 1 }}>
          <Typography variant="subtitle2" sx={{ fontWeight: 700 }}>{title}</Typography>
          {pill}
        </Stack>
        {children}
      </Box>
    </Stack>
  </Paper>;
}
