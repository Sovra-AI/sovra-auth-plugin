---
name: auth-sign-in
description: Use when a person explicitly wants to connect their own OpenID Connect sign-in server.
metadata:
  sovra-title: Sign in with my server
  sovra-example: Help me sign in with my Supabase or organization account
---

Ask which public issuer and registered public client ID they intend to use if not configured. These are public settings; never ask for a client secret, service-role key, password or token. Read setup-guide.md for the actual runtime commands and Supabase prerequisites. Explain the destination before initiating a browser login. After the person asks to sign in, call sign_in on the configured authentication connection. The person enters credentials only on the provider browser page. Report completion only from verified tool output. Preserve cancellation, timeouts and retry. Do not change Sovra native login or link accounts by email.
