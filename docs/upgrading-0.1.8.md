# Upgrade to 0.1.8

Version 0.1.8 applies the access check and the middleware to every message, also to one without an `id`, and changes how the login limit finds the address of a client.

- If Arc Relay runs behind a reverse proxy, a tunnel or a platform load balancer, set `ARC_RELAY_TRUSTED_PROXIES` (or `server.trusted_proxies`) to the address or address range of that proxy, as Arc Relay sees it. Without it all logins share one limit of 5 failed attempts per 15 minutes, and one person's typing errors can lock out everybody else for that time. API keys are not affected.
- List only proxies that you run. Every listed address can name any client address.
- If clients connect directly, no setting is needed.
- An invalid entry in the list stops the start with an error that names it.

What changes for clients:

- A request without an `id` is refused with status 400. Only `notifications/*` messages may omit it, and those must omit it.
- Of the notifications, only `notifications/initialized` is forwarded, because a tool server is shared by all clients. Others are accepted, logged and dropped. A cancelled call therefore keeps running on the tool server until it ends.
- The request log now also covers messages without an `id`, and calls refused because the user has no access to the server. Allowed connection and list messages (`initialize`, `ping`, the list methods and `notifications/initialized`) stay out of it, as before.

No database migration is required. For the changes of the version before, see [Upgrade to 0.1.7](upgrading-0.1.7.md).
