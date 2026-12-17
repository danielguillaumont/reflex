# Landscape for v8.0: phished sign-ins that outlive the password reset

Research behind BUILD_PLAN section 28, December 2026. Most sources are vendor research and news
coverage. Field names were checked against vendor docs on 2026-12-17; where a doc didn't say,
the code carries `TODO(verify)`.

## What changed in 2026

**Attackers stopped stealing keys and started phishing sign-ins.** Microsoft's 2026 Digital
Defense Report counts password attacks down 26% year on year, while the share of attacks using
adversary-in-the-middle phishing and token theft more than doubled in the first half of 2026
(as summarised by [OffSeq](https://radar.offseq.com/threat/2026-microsoft-digital-defense-report-credential-theft-clickfix-phishing-shifts-and-a-53-hour-b4ad5c69e7f4d944);
the report itself wasn't checked). The tool of choice is the OAuth device code flow: the
attacker starts a sign-in, and the victim types the attacker's code on the provider's real page.
No fake domain, no stolen password, MFA passed by the victim. It hit all three providers Reflex
covers.

1. **Entra: a rogue device that survives the reset.** From November 2026, a campaign phished
   326 people in 305 organisations with a fake NDA. Each approved code gave the attacker access
   and refresh tokens for the Microsoft Authentication Broker app; a script then registered a
   Windows device (468 in all, named `MH-` and 16 hex characters) and got a Primary Refresh
   Token. The PRT keeps working after a password reset, so the device has to be deleted first
   ([Huntress](https://www.huntress.com/blog/device-code-phishing-m365-registrations),
   [BleepingComputer](https://bleepingcomputer.com/news/security/device-code-phishing-campaign-plants-rogue-devices-in-305-entra-tenants),
   [Help Net Security](https://helpnetsecurity.com/2026/12/04/microsoft-entra-id-device-code-phishing),
   [CSO](https://www.csoonline.com/article/4256610/microsoft-365-attackers-are-bypassing-password-resets-by-registering-their-own-rogue-devices.html)).
   Elastic's guidance says the same about order: remove the device registration before revoking
   sessions, because device-bound PRTs survive `revokeSignInSessions` and a device left in place
   gets back in ([Elastic rule](https://www.elastic.co/guide/en/security/current/prebuilt-rule-8-19-28-entra-id-aitm-phishing-kit-chain-detected.html)).
   Microsoft's own write-up of the technique is from 2025
   ([Storm-2372](https://www.microsoft.com/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign/)).
2. **GitHub: OAuth tokens with workflow scope.** The GhostAction campaign (October 2026) used a
   reverse-proxy phishing page that quietly approved a GitHub device flow with `repo`,
   `workflow` and `read:org` scopes, then used the tokens to plant credential stealers in
   repositories. Most stolen tokens were used the same day and kept working
   ([The Hacker News](https://thehackernews.com/2026/10/ghostaction-attackers-plant-credential.html),
   [OpenSourceMalware](https://opensourcemalware.com/blog/ghostaction-phishing-campaign),
   [Aviatrix](https://aviatrix.ai/threat-research-center/ghostaction-attackers-plant-credential-stealer-disguised-as-font-in-94-github-repositories/)).
   Device code phishing aimed at AI coding CLIs was also reported in November
   ([Aviatrix](https://aviatrix.ai/threat-research-center/device-code-phishing-ai-coding-agents-github-copilot-cli-2026/);
   secondhand).
3. **AWS: IAM Identity Center's device authorization.** The same trick against `aws sso login`
   gives the attacker the victim's portal session and, through it, role credentials for every
   account the person can reach
   ([Christophe Tafani-Dereeper](https://blog.christophetd.fr/phishing-for-aws-credentials-via-aws-sso-device-code-authentication/),
   [Rami McCarthy](https://ramimac.me/aws-device-auth),
   [Common Fate](https://www.commonfate.io/blog/granted-mitigates-aws-phishing)). Disabling the
   user doesn't immediately invalidate the tokens already issued.
4. **Vishing to the same end.** Callers walked staff to spoofed SSO pages and registered their
   own MFA devices, then took data from Microsoft 365
   ([Aviatrix, December 2026](https://aviatrix.ai/threat-research-center/the-good-the-bad-and-the-ugly-in-cybersecurity-week-48-com-vishing-cloud-takeover-2026/)).

The common thread: **the password reset is the textbook response, and it doesn't end any of
these.** What the attacker holds is a device, an MFA method, a refresh token, an OAuth grant or
a portal session, each with its own way to be switched off, and one of them, the device, has to
go first.

## What defenders are told to do

- Block the device code flow with Conditional Access (authentication flows condition, transfer
  method `deviceCodeFlow`), excluding only the accounts that need it (Huntress; needs Entra ID
  P1).
- Protect security info registration and device registration with Conditional Access.
- On compromise: delete the rogue devices, remove the methods the attacker added, revoke
  sessions, then reset credentials (Huntress, Elastic).
- On GitHub: revoke the OAuth app authorization, review recent pushes and workflow changes.
- On AWS: delete the user's Identity Center sessions and treat role sessions issued in the window
  as stolen until they expire.

## Formats Reflex reads

| Source | Fields used | Checked |
|---|---|---|
| Entra sign-ins (Graph `signIn`, beta) | `userId`, `userPrincipalName`, `appId`, `ipAddress`, `createdDateTime`, `signInEventTypes` (`interactiveUser`, `nonInteractiveUser`), `authenticationProtocol` (`deviceCode`), `originalTransferMethod` (`deviceCodeFlow`), `incomingTokenType` (`primaryRefreshToken`, `refreshToken`), `sessionId`, `deviceDetail`, `status.errorCode` | Yes, except `deviceDetail.deviceId` |
| Entra audit (directoryAudit) | Category `Device`: "Register device", "Add device", "Add registered owner to device", "Delete device"; category `UserManagement`: "User registered security info" | Yes (activity names); the target fields are `TODO(verify)` |
| GitHub audit log | `hashed_token`, `programmatic_access_type`, `oauth_application_id`, `token_scopes`, `actor`, `user_agent` | Yes; the IP field and the OAuth authorisation event names are `TODO(verify)` |
| CloudTrail, IAM Identity Center | `CreateToken` and `GetRoleCredentials` (`sso.amazonaws.com`), `onBehalfOf.userId` | Event names yes; device authorisation isn't listed, and the grant type isn't logged |
| Conditional Access policies (Graph export) | `state`, `conditions.authenticationFlows.transferMethods`, `conditions.users`, `grantControls.builtInControls`, `conditions.applications.includeUserActions` | `TODO(verify)` |

## What v8.0 takes, and what it leaves

- **Taken:** people's sign-ins as a log; scoping what a phished sign-in left behind (devices,
  methods, sessions, OAuth tokens, portal sessions) in all three providers; two signals; an
  eviction plan in the order that holds, with proof that each piece is no longer used; a check
  that device code sign-in is blocked; the session race.
- **Left:** any new write operation (revoking sessions or deleting a device stays a printed step
  for a person); reading mail or file activity; judging whether a page was a phishing page; and
  Google or Okta.
