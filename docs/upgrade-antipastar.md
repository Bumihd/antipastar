# Upgrade from Pastegate to Antipastar

Pastegate is now called Antipastar (pronounced an-tee-PAS-tar). The repository is
https://github.com/Bumihd/antipastar. This page covers what an update of an existing
installation changes, what stays, and how to go back.

## What `install.sh --update` does

Run the update as usual, from the folder of the new release package:

```bash
sudo bash install.sh --update
```

On an installation of the old name (`/opt/pastegate`) it does this after the database
backup:

1. It moves every directory to the new name and leaves a symlink at the old path:

   | Old path | New path |
   |---|---|
   | `/opt/pastegate` | `/opt/antipastar` |
   | `/etc/pastegate` (`migration.env`, `tls/`) | `/etc/antipastar` |
   | `/var/lib/pastegate` (`SETUP_TOKEN`) | `/var/lib/antipastar` |
   | `/var/log/pastegate` (SIEM `file` destination) | `/var/log/antipastar` |
   | `/var/backups/pastegate` (nightly dumps) | `/var/backups/antipastar` |
   | `/var/backups/pastegate-update` (pre-update dumps) | `/var/backups/antipastar-update` |

2. Native installation only:
   - renames the service user and group `pastegate` to `antipastar` (same uid and gid,
     so file owners stay right);
   - replaces the systemd unit, the backup cron, the backup script and the logrotate
     file with `antipastar.service`, `/etc/cron.d/antipastar-backup`,
     `/usr/local/bin/antipastar-backup` and `/etc/logrotate.d/antipastar`. The new unit
     has `Alias=pastegate.service`, so `systemctl status pastegate` still works;
   - keeps copies of the old files in `/etc/antipastar/legacy` (`pastegate.service`,
     `pastegate-backup.cron`, `pastegate-backup`, `pastegate.logrotate`).
3. nginx is not touched. The old file names stay, and the certificate path
   `/etc/pastegate/tls` works through the symlink.
4. Container installation: the compose project keeps the name `pastegate` (containers
   `pastegate-*`, database volume `pastegate_pastegate_db`). It is recorded in the
   `# compose-project:` line of `compose.yml`. Compose commands need it:
   `docker compose -p pastegate -f compose.yml …` (or `podman compose`) in
   `/opt/antipastar`.

If a step of the move fails, the update undoes it and the old installation starts again.

Nightly dumps are now named `antipastar_*.sql.gz`. Older `pastegate_*.sql.gz` files stay
in the same directory.

## What stays the same

- Database name and roles: `pastegate`, `pastegate_app`, `pastegate_owner`. Renaming a
  role clears its MD5 password and would break a rollback to an older dump.
- Browser policy keys (`server_url`, `api_key`, `lang`, `user_identity`, `enforce`,
  `allow_bypass`, `report_identity`, `domain_rules`, `custom_rules`).
- The extension ID. Settings and history move to the new storage keys by themselves.
  A `config.js` built before the rename still works.
- Existing API keys (`pg_…`) and personal reporting tokens (`pgr_…`). New ones start
  with `ap_` and `apr_`.
- The organisation header `X-Pastegate-Org` is still read; the new name is
  `X-Antipastar-Org`.
- SSO groups `pastegate-<role>` still grant the role; the new name is
  `antipastar-<role>`.
- Existing TOTP entries in authenticator apps. New entries show the issuer
  "Antipastar".

The former names listed here (and the symlinks, the `pastegate.service` alias, old
extension storage keys and `PASTEGATE_CONFIG`) are accepted until 0.4 and removed in
0.4. Update every installation to 0.3 first.

## What changes in the SIEM

The field names follow the new name. Queued events and stored default values (syslog
APP-NAME, Sentinel stream) are renamed by the update.

| Before | Now |
|---|---|
| `pastegate.*` | `antipastar.*` |
| `event.module` `pastegate`, `event.dataset` `pastegate.paste` | `antipastar`, `antipastar.paste` |
| `observer.vendor`/`product` `Pastegate` | `Antipastar` |
| Sentinel `Custom-PastegateEvents` → `PastegateEvents_CL`, `PastegateVersion` | `Custom-AntipastarEvents` → `AntipastarEvents_CL`, `AntipastarVersion` |
| syslog APP-NAME `pastegate` | `antipastar` |

Update Wazuh decoders and rules and Sentinel tables and queries with the files in
`docs/siem/` before or right after the update; until then the SIEM does not match the
new events.

## What you need to change

- SIEM rules and queries (see above).
- Monitoring and scripts: use `antipastar.service` and the new paths. The old names
  keep working through the alias and the symlinks until 0.4.
- Log filters on the logger name: the JSON server log now writes `antipastar` instead
  of `pastegate`.
- SIEM agents reading `/var/log/pastegate` can stay as they are (symlink). For a new
  setup use `/var/log/antipastar`.
- SSO groups: rename them to `antipastar-<role>` before 0.4.

## Rollback

Going back to the previous release (0.2.0-alpha.1, which uses the old name) means
undoing the move as well. Run every command as root or with `sudo`.

### Native installation

1. Restore the database dump with the commands the update printed at the end (they
   still use the new paths, so run them before step 3). The dump is in
   `/var/backups/antipastar-update`.
2. Stop and remove the new service, cron, backup script and logrotate file:

   ```bash
   sudo systemctl disable --now antipastar
   sudo rm /etc/systemd/system/antipastar.service /etc/cron.d/antipastar-backup \
       /usr/local/bin/antipastar-backup /etc/logrotate.d/antipastar
   ```

3. Move the directories back (only where the old path is a symlink):

   ```bash
   sudo bash -c 'for old in /opt/pastegate /etc/pastegate /var/lib/pastegate /var/log/pastegate \
       /var/backups/pastegate /var/backups/pastegate-update; do
     new="${old/pastegate/antipastar}"
     if [ -L "$old" ] && [ -d "$new" ]; then rm "$old" && mv "$new" "$old"; fi
   done'
   ```

4. Rename the service user and group back:

   ```bash
   sudo usermod -l pastegate antipastar && sudo groupmod -n pastegate antipastar
   ```

5. Restore the saved files and enable the old service:

   ```bash
   L=/etc/pastegate/legacy
   sudo cp -p $L/pastegate.service /etc/systemd/system/pastegate.service
   sudo cp -p $L/pastegate-backup.cron /etc/cron.d/pastegate-backup
   sudo cp -p $L/pastegate-backup /usr/local/bin/pastegate-backup
   sudo cp -p $L/pastegate.logrotate /etc/logrotate.d/pastegate
   sudo systemctl daemon-reload
   sudo systemctl enable pastegate
   ```

6. The previous release logs in to the database as the owner: set `DATABASE_URL` in
   `/opt/pastegate/backend/.env` to the value of `MIGRATION_DATABASE_URL` in
   `/etc/pastegate/migration.env`.
7. From the folder of the previous release package: `sudo bash install.sh --update`.

### Container installation

1. Restore the database dump with the commands the update printed at the end.
2. Stop the app:

   ```bash
   cd /opt/antipastar && sudo docker compose -p pastegate -f compose.yml stop app
   ```

   (or `podman compose`).
3. Move the directories back as in step 3 of the native installation (`cd /` first).
4. The previous release logs in as the owner: set `DATABASE_URL` in
   `/opt/pastegate/backend/.env` to
   `postgresql://pastegate:<POSTGRES_PASSWORD from compose.yml>@db:5432/pastegate`.
5. From the folder of the previous release package: `sudo bash install.sh --update`.
