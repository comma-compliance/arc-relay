# Upgrade to 0.1.7

Version 0.1.7 limits access to stored server settings and applies current user rights on each new request.

- Install 0.1.7 and restart Arc Relay before entering any replacement credentials.
- Review administrators, users, profiles and API keys. Remove access that is no longer needed. Give each normal user a current profile before reconnecting their client.
- Replace credentials stored for servers that normal users could access on earlier versions. This includes API keys, passwords, private connection addresses, and OAuth client secrets and tokens. Revoke the old credentials with each service, reconnect OAuth services, and restart changed tool servers.
- Review provider access records and relay management changes for unexpected activity. A lack of suspicious records does not prove that stored credentials were never read.
- Reconnect clients. Keys tied to a profile the owner no longer has are rejected; create a replacement key using the owner's current profile if access is still intended.
- Keep backups and old logs private. Earlier versions may have recorded sensitive settings in errors.

Stored settings remain editable through an administrator's browser session. API responses omit settings even for administrator keys. Updates that omit settings preserve them. A change of server type requires new settings.

Removing the administrator role takes effect on the next request and expires pending invitations issued by that user. Deleting the user also deletes invitations they issued. Browser sessions and both API and OAuth credentials use the current user record. Pending server authorization requires the initiating user to remain an administrator and to finish in their signed-in browser. Existing requests that were already accepted may finish.

The upgrade needs no new configuration values or database migration. Returning to an older version restores the earlier access behavior and can expose replacement credentials again.
