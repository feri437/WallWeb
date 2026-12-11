# Sponsor request email — DRAFT, DO NOT SEND without Farham's approval

To: sponsor@psiphon.ca
From: [YOUR NAME] <[YOUR CONTACT EMAIL]>
Subject: Request to include Psiphon in WallWeb, a free open-source circumvention app for users in Iran

---

Hello Psiphon team,

I am writing to ask for permission — and the right configuration — to include
Psiphon in an Android app I am building, called **WallWeb**.

**What WallWeb is**

- A free, one-tap censorship-circumvention app aimed primarily at users in
  Iran, with a Persian (RTL) and English interface.
- Open source under AGPL-3.0: [REPO URL]. It already combines other free
  circumvention methods; Psiphon would be one selectable route alongside
  them, with country (egress region) selection.
- No ads, no subscriptions, no in-app purchases, no user accounts, and no
  user-supplied configs — the app only offers built-in free routes, so users
  cannot misuse it as a general-purpose proxy client for arbitrary servers.
- Distribution is outside app stores, via GitHub Releases and a Telegram
  channel ([CHANNEL URL / AUDIENCE SIZE, if you wish to include it]), because
  our users often cannot reliably reach app stores.
- I am an individual developer, not a company: [YOUR NAME], [CITY/COUNTRY —
  optional]. WallWeb has no revenue and no funding at present.

**What I am asking**

1. Permission to embed `psiphon-tunnel-core` (via your official Android
   library) in WallWeb and connect to the Psiphon network, with a
   PropagationChannelId and SponsorId issued for WallWeb, plus the embedded
   server entries and server-list configuration (remote/obfuscated list URLs
   and signature keys) that go with them.
2. Guidance on which of your programs fits us — a sponsor channel, Psiphon
   Forge, or something else — and on the terms. Because WallWeb is free,
   ad-free and open source with no revenue, I want to be transparent that we
   cannot pay commercial licensing fees. Is there a free, grant, or
   public-interest arrangement for projects like ours? If there is a fee,
   please tell me the range so I can judge honestly whether it is possible
   for us.
3. Any obligations that come with an issued config: sponsor homepages,
   attribution/branding wording, stats or feedback reporting, update cadence
   for the tunnel-core library, or restrictions on distribution channels.
4. How you would like the issued config values handled in an open-source
   project. My plan is to keep them out of the public repository and inject
   them at build time, but they will necessarily be present in the shipped
   APK. Please let me know if you require anything specific (for example,
   obfuscation, or a process to rotate values if they are abused by others).
5. If possible, a test/development channel first, so I can integrate and test
   with real users in Iran before any public release, and your expected
   timeline for a decision.

**What I will not do without your approval**

I understand from your Terms of Service that the Psiphon network may only be
used through client applications published by Psiphon Inc., and that
third-party or sponsored use requires your agreement. WallWeb therefore does
not include Psiphon today, does not use placeholder or copied configuration
values, and will not ship a Psiphon route unless you approve it. In the app,
Psiphon is currently shown honestly as "not yet available — permission from
Psiphon Inc. required", with a link to your official app.

I would be grateful for the chance to offer Psiphon to our users properly,
with correct attribution and a channel you can measure and, if necessary,
revoke. I am happy to provide the source code, a test build, expected user
numbers, or any other information you need to evaluate this request.

Thank you for your time, and for Psiphon's work for users in Iran.

Best regards,
[YOUR NAME]
WallWeb — [REPO URL]
[YOUR CONTACT EMAIL]
[TELEGRAM HANDLE — optional]

---

## Before sending (checklist for Farham)

- [ ] Fill every [BRACKETED] placeholder; decide whether to include audience
      numbers and location.
- [ ] Make sure the repo URL is public and the README matches what the email
      claims (AGPL-3.0, no ads, free routes only).
- [ ] Send from an email address you actually monitor; replies will go there.
- [ ] After sending, switch the in-app Psiphon wording to the
      "permission requested" variant in SPIKE.md §6 — not before.
