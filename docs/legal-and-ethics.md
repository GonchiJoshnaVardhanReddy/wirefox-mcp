# Legal and ethics

WireFox is a tool for authorized security work. Nothing in this repository grants permission to test any system. Permission comes from the system owner, in writing, before you act.

This document is not legal advice. Laws, contracts and professional obligations vary by jurisdiction and engagement. Consult qualified counsel and your client's rules of engagement.

## Authorization comes first

Before creating an engagement or running a single query:

1. Obtain written authorization that names the organization, the assets, the allowed methods, the testing window and the emergency contact.
2. Confirm you are authorized to act for the asset owner, not just for a brand or a domain that looks similar.
3. Understand exclusions: third-party hosting, shared infrastructure, payment processors, cloud provider services, employee devices, and anything the client did not authorize.
4. Agree on data handling: what you may collect, where it may be stored, who may see it, how long it is retained and how it is destroyed.
5. Agree on disclosure: who receives findings, in what form, and by when.
6. Keep the authorization and the engagement record together.

A domain resolving to an IP does not make the IP in scope. A subdomain hosted by a third party may not be covered by the client's authorization. Shared hosting, CDNs and cloud services can turn a "small" scan into a contractual or criminal problem.

## Legal risk areas

Depending on where you and the target are located, security testing can implicate:

- computer misuse and unauthorized access laws
- privacy and data protection laws
- interception and communications laws
- anti-hacking and anti-circumvention provisions
- export control and sanctions rules
- contractual terms of service for third-party APIs and platforms
- professional licensing and industry regulation
- employment and workplace monitoring rules

"Passive" collection is not automatically lawful. Querying third-party data sources, collecting personal information or correlating identities can still violate privacy law or a platform's terms. WireFox's scope engine is a technical control, not a legal opinion.

## Scope discipline

WireFox enforces engagements, but enforcement is only as good as the engagement you create:

- Authorize the smallest set of domains, IP ranges and methods that the work requires.
- Use exclusions for third-party and out-of-scope assets.
- Set a realistic expiration and testing window.
- Deny methods you do not need.
- Keep private-IP access off unless the client explicitly authorizes an internal lab.
- Do not widen scope mid-engagement without a new written authorization. Create a new engagement or update the record deliberately.

If a target behaves unexpectedly, if you encounter data you should not see, or if authorization is withdrawn, activate the emergency stop and stop work.

## Intrusive testing

Intrusive operations can alter state, crash services, corrupt data or affect other tenants. Before approving one:

- Confirm the exact target, operation and parameters in the approval request.
- Confirm the client authorized that level of testing and the testing window.
- Confirm backups, rollback plans and an emergency contact exist.
- Prefer non-destructive validation. Do not run exploit code, password attacks, destructive payloads or persistence.
- Test in a lab or staging environment first where possible.
- Stop on signs of instability.

WireFox requires human approval for intrusive and sensitive operations, but approval does not make an action safe or lawful. The approver owns that decision.

## Manual-only capabilities

The catalogue lists manual-only tools for honesty and inventory. WireFox does not execute them. Some are legitimate in authorized engagements (for example, read-only cloud posture collection or managed DAST platforms). Others are dangerous or prohibited in this project's model (credential dumping, C2, phishing, wireless attacks).

Listing a tool is not an endorsement. If you use a manual tool, you do so outside WireFox under your own authorization, supervision and legal review. The project's prohibition on credential theft, persistence, evasion, destructive exploitation and autonomous exploitation applies regardless of what a client asks for.

## Privacy and personal data

OSINT integrations can collect names, emails, usernames, breach references and infrastructure details. Treat personal data as regulated:

- Collect the minimum necessary for the engagement.
- Do not query breach data or personal accounts without a lawful basis and client authorization.
- Store data only in the engagement's evidence and database, with access controls.
- Respect retention limits; purge when the engagement ends.
- Do not publish personal data in reports unless the client needs it and it is lawful to include.
- Redact secrets and unnecessary personal details before sharing reports.
- Follow applicable breach-notification and data-subject-request obligations.

WireFox redacts secret-like fields in audit records, but that is not a complete data-protection program.

## Third-party services and terms

API adapters send queries to third parties (Shodan, Censys, VirusTotal, SecurityTrails, HIBP, GitHub, and others). Those services have their own terms, rate limits, acceptable-use policies and data retention. You are responsible for:

- having a valid account and API key,
- complying with the service's terms,
- not exceeding rate limits or scraping in violation of terms,
- understanding that queries and results may be logged or retained by the provider,
- not sending confidential target data to a provider that should not receive it.

WireFox does not bypass API terms, paywalls or access controls.

## Responsible disclosure

If you find a vulnerability:

1. Report it privately to the asset owner or the agreed contact.
2. Include enough detail to reproduce, but do not publish exploit code or sensitive data.
3. Agree on a disclosure timeline before publishing anything.
4. Do not access data beyond what is necessary to demonstrate the issue.
5. Do not use the finding for leverage, extortion or unauthorized further access.

Follow the client's disclosure policy and any applicable coordinated-disclosure rules.

## Ethics beyond compliance

Legal permission is a floor, not a ceiling. Ask:

- Would the asset owner be comfortable if they saw exactly what I ran?
- Am I collecting more data than the task needs?
- Could this disrupt a service, a person or a third party?
- Am I testing my skill or serving the client's security?
- Would I be comfortable defending this action in a report, an audit or a courtroom?
- Is the AI client being used to pressure me into expanding scope or skipping approval?

WireFox is designed so the model cannot grant itself authority. Keep it that way. Do not disable scope checks, weaken approvals, share approval tokens with an agent, or run manual-only tools through side channels to get around the design.

## Prohibited uses

Do not use WireFox, its adapters or its outputs to:

- access systems without authorization
- steal, dump or crack credentials
- establish persistence, backdoors or implants
- evade detection, logging or attribution
- conduct destructive or disruptive attacks
- deploy ransomware, wipers or malware
- phish, harvest credentials or run adversary-in-the-middle campaigns
- attack wireless networks, hardware or physical access controls
- conduct autonomous exploitation or lateral movement
- harass, stalk, dox or surveil individuals
- violate sanctions, export controls or platform terms
- misrepresent automated observations as verified exploits

These are out of scope by design. There is no configuration flag that enables them.

## Accuracy and reporting

Security reports can harm people and organizations when they are wrong. WireFox is built to keep unknown values unknown, but you remain responsible for:

- validating findings before calling them vulnerabilities
- distinguishing observations from proof of exploitability
- not inflating severity or confidence
- attributing tool output to the tool that produced it
- disclosing limitations and unrun tests
- correcting errors promptly

Do not let an AI client summarize a failed scan as a success, invent findings, or claim coverage that did not happen. The normalized result and evidence are the record.

## Data retention and destruction

At engagement close:

1. Deliver the agreed reports.
2. Retain records only as long as the contract, law and professional obligations require.
3. Purge evidence, reports and database records according to the retention policy.
4. Confirm destruction in writing if the client requires it.
5. Keep only what is necessary to defend the work or meet legal obligations.

Backups must follow the same retention and access rules as live data.

## Incident response

If something goes wrong — a service outage, unintended data access, a scope breach or a lost device:

1. Activate the emergency stop.
2. Stop testing and preserve logs and evidence.
3. Notify the client contact and your organization promptly.
4. Follow the agreed incident process and legal notification requirements.
5. Document what happened, what was affected and what you did.
6. Do not delete evidence to hide a mistake.

## No warranty

WireFox is provided under the Apache License 2.0, without warranties. The authors are not responsible for misuse, damage or legal consequences arising from your use. You are responsible for authorization, supervision, legality and the safety of every action you take.

## A practical pre-flight checklist

- [ ] Written authorization names the assets, methods and window
- [ ] Exclusions and third-party assets are understood
- [ ] Engagement created with the minimum scope and a realistic expiry
- [ ] Emergency contact and stop procedure agreed
- [ ] Data handling, retention and disclosure agreed
- [ ] Intrusive actions have a named human approver and a rollback plan
- [ ] API credentials are valid and terms are respected
- [ ] Logs, evidence and reports are stored securely
- [ ] The AI client is instructed not to expand scope or self-approve
- [ ] You are prepared to stop and report if something goes wrong
