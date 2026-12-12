import React, { useEffect } from 'react';
import {
  Alert, Box, Button as MuiButton, Chip, CircularProgress, CssBaseline, Dialog, DialogActions,
  DialogContent, DialogTitle, FormControlLabel, IconButton as MuiIconButton, Paper, Snackbar,
  Stack, Switch, TextField, ThemeProvider, Typography, createTheme,
  type AlertColor, type ButtonProps as MuiButtonProps, type SxProps, type TextFieldProps, type Theme
} from '@mui/material';
import { useAppStore } from './store/useAppStore';

/** MUI поставляется со стандартными светлой/тёмной палитрами — не задаём свои цвета и компоненты. */
export function AppThemeProvider({ children }: { children: React.ReactNode }) {
  const theme = useAppStore((state) => state.settings.theme);
  const muiTheme = React.useMemo(
    () => createTheme({ palette: { mode: theme === 'dark' ? 'dark' : 'light' } }),
    [theme]
  );
  return <ThemeProvider theme={muiTheme}><CssBaseline />{children}</ThemeProvider>;
}

type ActionButtonProps = Omit<MuiButtonProps, 'children' | 'loading' | 'action'> & {
  /** Ключ операции: пока она выполняется, кнопка показывает стандартный индикатор MUI. */
  action?: string;
  loading?: boolean;
  icon?: React.ReactNode;
  iconOnly?: boolean;
  iconSize?: number;
  children?: React.ReactNode;
};

export function ActionButton({ action, loading, icon, iconOnly, iconSize = 16, children, disabled, onClick, ...rest }: ActionButtonProps) {
  const globalBusy = useAppStore((state) => state.busy);
  const pending = useAppStore((state) => state.pendingAction);
  const setPendingAction = useAppStore((state) => state.setPendingAction);
  const spinning = Boolean(loading || (action && pending === action));

  useEffect(() => {
    if (action && !globalBusy && pending === action) setPendingAction(null);
  }, [action, globalBusy, pending, setPendingAction]);

  const handleClick: React.MouseEventHandler<HTMLButtonElement> = (event) => {
    if (action) setPendingAction(action);
    onClick?.(event);
  };
  const isDisabled = disabled || globalBusy || Boolean(loading);

  if (iconOnly) {
    return <MuiIconButton {...rest} aria-busy={spinning} disabled={isDisabled} onClick={handleClick} size="small">
      {spinning ? <CircularProgress size={iconSize} /> : icon}
    </MuiIconButton>;
  }
  return <MuiButton {...rest} aria-busy={spinning} disabled={isDisabled} loading={spinning} loadingPosition="start"
    startIcon={icon ? <>{icon}</> : undefined} onClick={handleClick}>
    {children}
  </MuiButton>;
}

export function Field({ label, ...props }: TextFieldProps & { label: React.ReactNode }) {
  return <TextField label={label} size="small" fullWidth {...props} />;
}

export function SelectField({ label, children, slotProps, ...props }: Omit<TextFieldProps, 'children'> & { label: React.ReactNode; children: React.ReactNode }) {
  return <TextField select label={label} size="small" fullWidth
    slotProps={{ ...slotProps, select: { native: true, ...slotProps?.select } }} {...props}>{children}</TextField>;
}

export function StatusChip({ tone = 'gray', label, small = true }: { tone?: 'green' | 'yellow' | 'red' | 'gray'; label: React.ReactNode; small?: boolean }) {
  const color = tone === 'green' ? 'success' : tone === 'yellow' ? 'warning' : tone === 'red' ? 'error' : 'default';
  return <Chip size={small ? 'small' : 'medium'} variant="outlined" color={color} label={label} />;
}

export function Notice({ severity = 'info', children, className, action, sx, icon, onClose }: { severity?: AlertColor; children?: React.ReactNode; className?: string; action?: React.ReactNode; sx?: SxProps<Theme>; icon?: React.ReactNode | false; onClose?: React.EventHandler<React.SyntheticEvent> }) {
  return <Alert severity={severity} className={className} action={action} sx={sx} icon={icon} onClose={onClose}>{children}</Alert>;
}

export function SectionCard({ title, subtitle, action, children, sx }: { title?: React.ReactNode; subtitle?: React.ReactNode; action?: React.ReactNode; children?: React.ReactNode; sx?: SxProps<Theme> }) {
  return <Paper sx={{ p: 2.5, ...sx }}>
    {(title || action) && <Stack direction="row" spacing={2} sx={{alignItems: 'flex-start', justifyContent: 'space-between',  mb: 2 }}>
      <Box sx={{ minWidth: 0 }}>
        {title && <Typography variant="h6" component="h2">{title}</Typography>}
        {subtitle && <Typography variant="body2" color="text.secondary">{subtitle}</Typography>}
      </Box>
      {action && <Box sx={{ flexShrink: 0 }}>{action}</Box>}
    </Stack>}
    {children}
  </Paper>;
}

export function PageHeading({ eyebrow, title, description, actions }: { eyebrow: string; title: string; description: string; actions?: React.ReactNode }) {
  return <Stack direction={{ xs: 'column', sm: 'row' }} spacing={2} sx={{alignItems: { xs: 'flex-start', sm: 'flex-end' }, justifyContent: 'space-between',  mb: 3 }}>
    <Box>
      <Typography variant="overline" color="primary" sx={{ fontWeight: 700, letterSpacing: 1.4 }}>{eyebrow}</Typography>
      <Typography variant="h4" component="h1" sx={{ fontWeight: 600 }}>{title}</Typography>
      <Typography variant="body2" color="text.secondary">{description}</Typography>
    </Box>
    {actions && <Stack direction="row" spacing={1} useFlexGap sx={{ flexWrap: 'wrap' }}>{actions}</Stack>}
  </Stack>;
}

export function EmptyState({ icon, title, text, action }: { icon: React.ReactNode; title: string; text: string; action?: React.ReactNode }) {
  return <Paper variant="outlined" sx={{ p: 4, textAlign: 'center' }}>
    <Box sx={{ width: 56, height: 56, borderRadius: '50%', display: 'grid', placeItems: 'center', mx: 'auto', mb: 2, bgcolor: 'action.hover', color: 'text.secondary' }}>{icon}</Box>
    <Typography variant="h6">{title}</Typography>
    <Typography variant="body2" color="text.secondary" sx={{ maxWidth: 440, mx: 'auto', my: 1.5 }}>{text}</Typography>
    {action}
  </Paper>;
}

export function Modal({ title, subtitle, onClose, children }: { title: string; subtitle?: string; onClose: () => void; children: React.ReactNode }) {
  return <Dialog open onClose={(_, reason) => {
    if (reason === 'backdropClick' || reason === 'escapeKeyDown') onClose();
  }} fullWidth maxWidth="sm">
    <DialogTitle>
      {title}
      {subtitle && <Typography component="span" variant="body2" color="text.secondary" sx={{ display: 'block' }}>{subtitle}</Typography>}
    </DialogTitle>
    <DialogContent dividers>{children}</DialogContent>
  </Dialog>;
}

export function ModalActions({ children }: { children: React.ReactNode }) {
  return <DialogActions>{children}</DialogActions>;
}

export function Toggle({ checked, onChange, danger = false, disabled = false, label }: { checked: boolean; onChange: (value: boolean) => void; danger?: boolean; disabled?: boolean; label?: string }) {
  return <Switch checked={checked} onChange={(_, value) => onChange(value)} disabled={disabled}
    color={danger ? 'error' : 'primary'} slotProps={{ input: { 'aria-label': label ?? 'Переключатель' } }} />;
}

export function ToggleRow({ title, checked, onChange, danger = false, disabled = false }: { title: string; checked: boolean; onChange: (value: boolean) => void; danger?: boolean; disabled?: boolean }) {
  return <FormControlLabel sx={{ width: '100%', justifyContent: 'space-between', m: 0 }} labelPlacement="start" label={<Typography variant="body2">{title}</Typography>} disabled={disabled}
    control={<Toggle checked={checked} onChange={onChange} danger={danger} disabled={disabled} label={title} />} />;
}

export function Toaster() {
  const toast = useAppStore((state) => state.toast);
  const clearToast = useAppStore((state) => state.clearToast);
  const severity: AlertColor = toast?.type === 'error' ? 'error' : toast?.type === 'warning' ? 'warning' : toast?.type === 'success' ? 'success' : 'info';
  return <Snackbar open={Boolean(toast)} autoHideDuration={4800} onClose={(_, reason) => { if (reason !== 'clickaway') clearToast(); }}
    anchorOrigin={{ vertical: 'bottom', horizontal: 'right' }}>
    <Alert severity={severity} variant="filled" onClose={clearToast}>{toast?.message}</Alert>
  </Snackbar>;
}
