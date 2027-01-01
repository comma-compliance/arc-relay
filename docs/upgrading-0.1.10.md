# Upgrade to 0.1.10

Version 0.1.10 makes a sign-in work only on the tool server it was approved for. Upgrade soon if people connect apps to Arc Relay by signing in. No new setting is needed, and there is no database migration.

What you notice after the upgrade:

- The page that asks to approve an app names the tool server, or says that the app asks for all of them. Older apps do not name a server and get all servers that the person can use, as before.
- An app that used one sign-in for several servers is asked to sign in again for each of them. If an app shows an error instead, sign out of Arc Relay in the app, or remove and add the server there.
- A sign-in that names another address than this Arc Relay is refused. If Arc Relay is reached under several addresses, connect apps to the one in `ARC_RELAY_BASE_URL` (or `server.base_url`).
- After an administrator renames a tool server, apps sign in to it again.

API keys do not change. They work on every server that their user or profile may use.

Back to 0.1.9: the older version starts with the same database, and nobody has to sign in again.
