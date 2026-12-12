import type { ProfileRecord } from '@shared/types';
import { Store } from './store';
import { SecretStore } from './secretStore';
import { DEPLOY_SECRET_PREFIX } from './deployService';

/** Cascades are isolated workspaces: each one owns its servers, settings and deploy secrets. */
export class ProfileService {
  constructor(private readonly store: Store, private readonly secrets: SecretStore) {}

  list(): ProfileRecord[] { return this.store.listProfiles(); }

  current(): ProfileRecord | null { return this.store.getActiveProfile(); }

  create(name: string): ProfileRecord {
    const profile = this.store.createProfile(name);
    const active = this.store.switchProfile(profile.id);
    if (!active) throw new Error('Не удалось переключиться на новый профиль.');
    this.store.addEvent('info', 'Создан новый каскад', `Профиль «${name}» открыт с пустыми серверами и настройками.`);
    return active;
  }

  switch(id: string): ProfileRecord {
    const active = this.store.switchProfile(id);
    if (!active) throw new Error('Профиль не найден.');
    this.store.addEvent('info', 'Переключение каскада', `Активный профиль: «${active.name}».`);
    return active;
  }

  rename(id: string, name: string): void {
    const before = this.list().find((profile) => profile.id === id);
    if (!before) throw new Error('Профиль не найден.');
    this.store.renameProfile(id, name);
    this.store.addEvent('info', 'Профиль переименован', `«${before.name}» → «${name}».`);
  }

  remove(id: string): void {
    const profile = this.list().find((item) => item.id === id);
    if (!profile) throw new Error('Профиль не найден.');
    const { authRefs, cascadeId } = this.store.deleteProfile(id);
    for (const ref of authRefs) this.secrets.delete(ref);
    if (cascadeId) this.secrets.delete(`${DEPLOY_SECRET_PREFIX}${cascadeId}`);
    this.store.addEvent('warning', 'Каскад удалён', `Профиль «${profile.name}» и его секреты удалены.`);
  }
}
