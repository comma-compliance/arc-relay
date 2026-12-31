# Upgrade to 0.1.9

Version 0.1.9 repairs security faults in the sign-in for MCP clients, in the login page and in the server catalog. Administrators should upgrade soon. No new setting is needed.

What you notice after the upgrade:

- Everybody signs in to the web UI once again. Sessions are now stored as hashes, so the old ones are removed. API keys and connected clients keep working.
- The page that asks to approve a client shows where the sign-in goes. Approve only when you started the sign-in yourself.
- A client must register a complete return address: `https`, `http` on `localhost`, `127.0.0.1` or `[::1]`, or the scheme of an app such as `cursor://`. A client that registered another kind of address earlier is refused and must register again.
- A client that registers and that nobody approves is removed after 7 days.
- Client registration and the start of a device sign-in are limited to 60 per 15 minutes and address. If Arc Relay runs behind a reverse proxy, set `ARC_RELAY_TRUSTED_PROXIES`, or all clients share that limit. See [Upgrade to 0.1.8](upgrading-0.1.8.md).
- The archive page no longer shows the stored token. Leave the field empty to keep it. A new archive address on another host needs the token again.

What changes for tool servers:

- Arc Relay follows a redirect only on the same host and port, or from `http` to `https` on the default ports. If a tool server, a token address, an archive or an alert webhook redirects elsewhere, enter the final address.
- Addresses of a sign-in server that Arc Relay finds by itself must be public and use `https`. You can still enter an internal address by hand. For servers added from now on, a token address found this way is checked again at every use. Servers from before the upgrade keep working as they did; to get the check there too, empty the token address and save the server.
- `POST` and `PUT` on `/api/servers` refuse a config that lacks what the server type needs or has an address that is not `http` or `https`. Addresses inside your own network stay allowed.
- Users with a profile see only the endpoints of that profile in the web UI and in the API. Subscribing to a resource needs the permission for it, and resource templates need the permission for at least one resource of that server.

What changes on disk:

- The database, its backups and its companion files are readable only for the account that runs Arc Relay (mode 0600). If a backup job runs under another account, let it run under this one.
- The archive token and the addresses of alert webhooks are encrypted with `ARC_RELAY_ENCRYPTION_KEY`. Copies of the database from before the upgrade still hold them as plain text, and so do the two automatic backups for up to 12 hours. If other people could read those files, replace the token.

Back to 0.1.8: the older version starts with the upgraded database. Everybody signs in again. It cannot read the encrypted archive token and webhook addresses, so save them once more. Stop your MCP clients until that is done: a message archived before that keeps the unreadable token, and 0.1.8 cannot repair it. After a later upgrade to 0.1.9, save the archive settings and press "Retry Now" to repair and send such messages.
