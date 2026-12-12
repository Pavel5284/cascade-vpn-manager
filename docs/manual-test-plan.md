# Ручной тест-план

## Проверка приложения

- [ ] `npm install` завершается без ошибок.
- [ ] `npm test` проходит unit-тесты чистых генераторов.
- [ ] `npm run build` собирает main, preload и renderer.
- [ ] `npm run dev` открывает desktop UI.
- [ ] Проверить тёмную и светлую тему, модальные окна, длинные списки и масштаб Windows.
- [ ] Проверить, что произвольная навигация и `window.open` блокируются.
- [ ] Убедиться, что IPC отклоняет вызовы от неизвестного sender/origin.

## SSH на отдельной Ubuntu Server 24.04 VM

- [ ] Добавить VM с неверным host key fingerprint и убедиться, что пароль не отправляется до подтверждения.
- [ ] Подтвердить fingerprint и проверить root SSH login по паролю.
- [ ] Ввести неверный пароль дважды и убедиться, что circuit breaker прекращает новые попытки.
- [ ] Проверить, что пароль/UUID/private key/VLESS link не попадают в журнал приложения.
- [ ] Проверить Preflight на VPS тарифного класса 1 GiB: MemTotal около 960 MiB не должен блокировать запуск; SWAP должен отображаться отдельно.
- [ ] Сверить `lsblk` physical device GB с root FS GiB: диск около 10 GB с root FS около 8.6 GiB должен проходить как 10-GB класс.
- [ ] На тестовой VM без SWAP нажать «Настроить SWAP»: приложение должно создать `/swapfile-cascade` 1 GiB, выставить 0600, активировать его и добавить запись в `/etc/fstab`.
- [ ] Повторно нажать «Настроить SWAP»: существующий SWAP не должен быть перезаписан.
- [ ] Проверить сценарий свободного места менее 1.2 GiB: действие должно безопасно пропуститься.
- [ ] Проверить оставшиеся read-only проверки Preflight: UID, OS, arch, RAM, SWAP, disk device, root FS, virt, listening ports, installed components.

## Харденинг в disposable VM (не на production)

- [ ] До запуска сохранить снимок VM и убедиться, что доступна консоль гипервизора.
- [ ] Проверить нестандартный SSH-порт (например, 2222): allow правило должно использовать фактический порт из SSH_CLIENT.
- [ ] Убедиться, что `00-cascade-hardening.conf` содержит `PasswordAuthentication yes` и `PermitRootLogin yes`.
- [ ] Проверить `sshd -T` и выполнить новое SSH-подключение по паролю.
- [ ] Если в VM предварительно подложить невалидный drop-in, убедиться, что скрипт восстанавливает backup при ошибке.
- [ ] Проверить порядок UFW: SSH allow и role allow появляются до `ufw --force enable`.
- [ ] Проверить MAIN inbound открыт только на клиентский порт; AUX inbound разрешён только с IP MAIN.
- [ ] Проверить `ufw status verbose`, включая IPv6.
- [ ] Проверить `fail2ban-client -t`, jail `sshd`, canary ban/unban и `ignoreip`.
- [ ] Проверить `unattended-upgrades` enabled, `Automatic-Reboot false`.
- [ ] Проверить sysctl: BBR/FQ если доступно, syncookies, redirects/source route off, `ip_forward` не включён специально, `rp_filter` не изменён.
- [ ] Убедиться, что подтверждённый харденинг автоматически создаёт persistent 1-GiB SWAP при отсутствии и достаточном месте.
- [ ] Применить харденинг повторно и убедиться в идемпотентности.
- [ ] Сымитировать недоступный SSH после изменения и убедиться в автоматическом rollback через исходную сессию.

## Реальный каскад

Эти тесты остаются заблокированными до реализации следующих фаз:

- [ ] Xray AUX install, `xray run -test`, service active, restricted inbound.
- [ ] 3x-ui MAIN install, panel only on loopback, panel port closed from external network.
- [ ] Version-pinned Panel API login, inbound creation, template read/write, Xray restart and template reread.
- [ ] VLESS client connects via MAIN; public destination sees AUX IP; selected Russian destination sees MAIN IP.
- [ ] Fail-closed: AUX down must not fall back to MAIN.
- [ ] Panel SSH tunnel and embedded WebContentsView session.
- [ ] E2E tests, snapshot/restore and AUX replacement rollback.
