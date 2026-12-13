# Sign in with your own service

This guide describes the native Advanced sign-in integration in
[Sovra PR #94](https://github.com/Sovra-AI/SovraHarness/pull/94).
It is a preview, not a promise that your installed version includes these controls.
The authentication companion is bundled with that integration: you do not need
to sign in or install a workspace plugin first.

## Start from Sovra

1. Choose **Advanced sign-in** on the first screen. If you only want to work on
   this computer, use the local option instead; no cloud setup is needed.
2. Choose the service that manages your account using the table below.
3. Enter the public connection details supplied by your project owner or
   organisation. Each field explains what belongs there.
4. Choose **Connect and sign in**. Project accounts use the email and password
   fields in Sovra. Browser options open the service's own sign-in page.
5. If asked, enter your authenticator code and choose **Verify and sign in**.
   Wait until Sovra opens the workspace; opening a browser alone is not success.

You can also find the sign-in capability in **Skills**, or use `/sign-in`.

## Choose the matching account

| Sovra option | What you need | Who prepares it |
| --- | --- | --- |
| Supabase project | Project URL, publishable key, and an account in that project | The project owner enables email/password authentication and creates or invites the account. Obtain public details from the project's Connect dialog. |
| Google Firebase / Identity Platform | Project ID, Web API Key, account email/password; tenant ID only when supplied | The project owner enables email/password sign-in and supplies the intended tenant if used. |
| Google or Google Workspace | A Desktop app client ID | The app owner configures Google sign-in and any required consent or test-user access. Your Google password is entered in the browser. |
| Microsoft Azure / Entra | Application (client) ID and Directory (tenant) ID | Your organisation registers a public desktop application. Choose its public, US Government or China cloud as instructed. |
| Supabase OAuth server | Project URL and public OAuth client ID | The owner enables the OAuth server and configures its login/consent page. This is different from ordinary Supabase project-account sign-in. |
| Another sign-in server | Exact issuer address and public desktop client ID | Your organisation supplies a compatible OpenID Connect configuration. |

A Google Cloud project ID is not a Google account client ID. An Azure subscription
ID is not an Entra application ID. Ask the service owner for the named fields;
do not substitute administrator keys or service-account files.

## Return, retry or leave

- **Use saved sign-in** checks the saved account again. An expired or removed
  sign-in may require you to sign in afresh.
- A failed attempt preserves public connection details. Passwords and verification
  codes are cleared; enter them again when retrying.
- For project accounts, **Send password reset email** uses the service's existing
  recovery page. Check your inbox and spam folder. This does not create an account
  or sign you in.
- **Cancel sign-in** stops the attempt. **Remove saved sign-in…** asks before
  removing this connection's saved credentials from the computer; it keeps files.

Phone-only verification, CAPTCHA and passkeys need a suitable provider browser
flow; the direct project form does not bypass those requirements. Signing in
does not automatically grant access to manage cloud resources or a Kubernetes
cluster. Those services must grant access separately.

## For the service owner

Use public desktop registrations for browser sign-in, with the companion callback
`http://127.0.0.1:45876/callback` registered as permitted by the provider.
No client secret belongs in Sovra. Follow the provider's platform-specific
registration requirements and configure its recovery pages before inviting users.

- [Supabase public keys and Connect dialog](https://supabase.com/docs/guides/getting-started/api-keys)
- [Firebase API key configuration and restrictions](https://firebase.google.com/docs/projects/api-keys)
- [Google desktop sign-in](https://developers.google.com/identity/protocols/oauth2/native-app)
- [Entra desktop registration](https://learn.microsoft.com/en-us/entra/identity-platform/scenario-desktop-app-registration)
- [Entra callback requirements](https://learn.microsoft.com/en-us/entra/identity-platform/reply-url)
- [Companion setup and Supabase OAuth server requirements](../skills/auth-sign-in/setup-guide.md)

Local Supabase native sign-in has been verified. Deployment-specific policies,
other providers and installed-platform journeys still need their own verification.
