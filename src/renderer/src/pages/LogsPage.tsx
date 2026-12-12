import React, { useState } from 'react';
import { Box, Stack, Typography } from '@mui/material';
import { Terminal, Trash2 } from 'lucide-react';
import { useAppStore } from '../store/useAppStore';
import { ActionButton, PageHeading, SectionCard } from '../ui';
import { fmtDate } from '../format';

export function LogsPage({ events, onClear }: { events: ReturnType<typeof useAppStore.getState>['events']; onClear: () => void }) {
  const [clearing, setClearing] = useState(false);
  async function clearEvents() {
    setClearing(true);
    useAppStore.getState().setBusy(true);
    try { await onClear(); }
    finally { setClearing(false); useAppStore.getState().setBusy(false); }
  }
  return <>
    <PageHeading eyebrow="История операций" title="Журнал" description="События, проверки и статусы. Секретные значения перед записью маскируются."
      actions={<ActionButton variant="outlined" loading={clearing} startIcon={<Trash2 size={14} />} onClick={() => void clearEvents()} disabled={!events.length}>Очистить журнал</ActionButton>} />
    <SectionCard title="События приложения" subtitle={`${events.length} записей`} action={<Box sx={{ color: 'text.secondary' }}><Terminal size={20} /></Box>}>
      {events.length ? <Stack spacing={0} divider={<Box sx={{ borderBottom: 1, borderColor: 'divider' }} />}>
        {events.map((event) => <Stack key={event.id} direction="row" spacing={1.5} sx={{ py: 1.5 }}>
          <Box sx={{ width: 8, height: 8, mt: 0.75, borderRadius: '50%', flexShrink: 0, bgcolor: event.level === 'success' ? 'success.main' : event.level === 'error' ? 'error.main' : event.level === 'warning' ? 'warning.main' : 'text.disabled' }} />
          <Box sx={{ flex: 1, minWidth: 0 }}>
            <Stack direction="row" spacing={1} sx={{ justifyContent: 'space-between' }}>
              <Typography variant="body2" sx={{ fontWeight: 600 }}>{event.title}</Typography>
              <Typography variant="caption" color="text.secondary">{fmtDate(event.ts)}</Typography>
            </Stack>
            <Typography variant="body2" color="text.secondary" sx={{ overflowWrap: 'anywhere' }}>{event.message}</Typography>
          </Box>
        </Stack>)}
      </Stack> : <Typography variant="body2" color="text.secondary">Журнал пока пуст. События появятся после добавления серверов и запуска проверок.</Typography>}
    </SectionCard>
  </>;
}
