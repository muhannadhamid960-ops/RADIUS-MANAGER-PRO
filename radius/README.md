# FreeRADIUS SQL deployment

The Ubuntu installer installs the FreeRADIUS server and MySQL driver, creates a dedicated SQL database and restricted account, imports the schema shipped with the installed Ubuntu package, enables the SQL module and SQL processing in the default virtual servers, validates with `freeradius -XC`, then restarts the daemon.

## Scope and remaining work
- The standard `radcheck`, `radreply`, `radacct`, `radpostauth`, `nas` and related tables are initialized from the installed package schema.
- `read_clients = yes` loads NAS clients from the SQL `nas` table at FreeRADIUS startup. NAS clients are loaded only at daemon startup. After adding a NAS in the dashboard, run `sudo systemctl restart freeradius` on the Ubuntu host to load the new client.
- Application and RADIUS SQL accounts are separate.
- The RADIUS database password is generated at install time and stored in the root-only `/etc/radius-manager-pro.env`.
- No NAS is automatically registered; add the actual router source IP and a unique strong shared secret before sending RADIUS packets.
- Subscriber credentials are not yet provisioned by the application. PPP/Hotspot authentication is not considered operational until provisioning and a real NAS Access-Request/Accounting test pass.

Restrict UDP 1812/1813 to trusted NAS addresses. Never expose them publicly. Never commit shared secrets or subscriber passwords to Git.
