import { z } from 'zod';

export const hostnameSchema = z.string().trim().min(1).max(253).refine((value) => {
  const domain = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/i;
  const ipv4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;
  const ipv6 = /^[0-9a-f:]+$/i;
  return domain.test(value) || ipv4.test(value) || (value.includes(':') && ipv6.test(value));
}, 'Укажите IP-адрес или доменное имя без порта и URL-параметров');
const hostname = hostnameSchema;
export const sniHostnameSchema = hostnameSchema.refine((value) => {
  const ipv4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;
  return !ipv4.test(value) && !value.includes(':') && value.includes('.');
}, 'SNI должен быть доменным именем, а не IP-адресом');

export const serverDraftSchema = z.object({
  id: z.string().uuid().optional(),
  label: z.string().trim().min(1).max(60),
  role: z.enum(['main', 'main-parallel', 'aux', 'aux-standby', 'retired']),
  host: hostname,
  publicHost: z.union([sniHostnameSchema, z.literal('')]).optional(),
  sshPort: z.number().int().min(1).max(65535).default(22),
  sshUser: z.string().trim().min(1).max(32).default('root'),
  password: z.string().min(1).max(4096)
});

export const profileNameSchema = z.string().trim().min(1).max(60);
export const profileIdSchema = z.object({ id: z.string().uuid() });
export const profileRenameSchema = z.object({ id: z.string().uuid(), name: profileNameSchema });
export const stateRestoreSchema = z.object({
  mode: z.enum(['replace', 'merge']).default('replace'),
  dropProfileId: z.string().uuid().optional()
});

export const serverIdSchema = z.object({ id: z.string().uuid() });
export const trustHostKeySchema = z.object({ id: z.string().uuid(), fingerprint: z.string().min(10).max(512) });
export const serverPublicHostSchema = z.object({ id: z.string().uuid(), publicHost: z.union([sniHostnameSchema, z.literal('')]) });
export const execSchema = z.object({ id: z.string().uuid(), command: z.string().min(1).max(30000), timeoutMs: z.number().int().min(1000).max(600000).default(30000) });
export const pingSchema = z.object({ host: hostname, port: z.number().int().min(1).max(65535).optional() });
export const settingsSchema = z.object({
  theme: z.enum(['dark', 'light']),
  language: z.enum(['ru', 'en']),
  monitorIntervalSec: z.number().int().min(15).max(600),
  monitoringEnabled: z.boolean(),
  autoCoverTarget: z.boolean().default(false),
  autoFailoverAux: z.boolean().default(false),
  serverSideCoverAuto: z.boolean().default(false),
  startMinimized: z.boolean(),
  autoStart: z.boolean()
});
export const cascadeSettingsSchema = z.object({
  clientPort: z.number().int().min(1).max(65535),
  auxPort: z.number().int().min(1).max(65535),
  panelPort: z.number().int().min(20000).max(60000),
  clientSni: hostname,
  clientCoverTarget: sniHostnameSchema.optional(),
  coverTargetCandidates: z.array(sniHostnameSchema).max(64).optional(),
  auxSni: hostname,
  blockBittorrent: z.boolean(),
  useGeoTags: z.boolean(),
  dnsRouting: z.boolean(),
  forceDirectDomains: z.array(hostname).max(500),
  forceAuxDomains: z.array(hostname).max(500),
  fallbackToMain: z.boolean()
});

export const clientLinkSchema = z.object({
  uuid: z.string().uuid(),
  host: hostnameSchema,
  port: z.number().int().min(1).max(65535),
  publicKey: z.string().min(16).max(256).regex(/^[A-Za-z0-9_+\-/=]+$/),
  shortId: z.string().regex(/^[a-fA-F0-9]{8,16}$/),
  sni: hostnameSchema,
  remark: z.string().trim().min(1).max(80)
});

export const sniProbeSchema = z.object({ serverId: z.string().uuid(), sni: sniHostnameSchema });
export const sniApplySchema = z.object({ target: z.enum(['client', 'aux']), sni: sniHostnameSchema });
export const coverTargetApplySchema = z.object({ target: sniHostnameSchema });
