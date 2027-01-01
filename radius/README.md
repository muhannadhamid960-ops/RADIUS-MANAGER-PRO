# FreeRADIUS integration status

FreeRADIUS integration is not enabled by the current installer. Do not point production NAS devices at this host yet.

The next integration step is to install the Ubuntu packages `freeradius` and `freeradius-mysql`, create and secure a dedicated RADIUS SQL schema using the schema shipped by the installed package, enable the SQL module, and configure each MikroTik NAS with a unique shared secret. The application must then provision and revoke `radcheck` / `radreply` records transactionally and expose accounting data from `radacct`.

Do not reuse the application database account as a FreeRADIUS account. Do not commit NAS shared secrets or subscriber passwords to Git.
