# DNS on Iran national network (2026-12-13)

Added free Iran-only anti-sanction resolvers Begzar 185.55.226.26 and
403.online 10.202.10.202 alongside existing Shecan/Electro. These are
plain DNS, DNS-only/direct mode only, never in-tunnel on foreign exit,
never auto-picked. They can help sanction-blocked services; they do
not change exit IP generally, do not bypass state filtering, and the
operator sees queries / sanctioned-domain traffic may transit its
proxy. No permanence guarantee.

dnstt already exists as Tor pluggable transport fallback via Moat
bridges. Public Tor dnstt bridges are free but volunteer-run, slow,
and not guaranteed permanent; no paid PremierVPN/SlipNet servers or
account-gated LOFAQ nodes were added (not genuinely free permanent).
During a full national-network isolation / BGP withdrawal, no DNS
method can guarantee foreign exit; dnstt only works if some resolver
path still reaches the delegated zone.
