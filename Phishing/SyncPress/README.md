# SyncPress (December 2026)

Operation SyncPress runs three criminal businesses on compromised WordPress sites: fake plugins (`wordpress-api-sync`, `wp-sync-api`) that support site-admin credential phishing, ClickFix visitor lures that end in a persistent Node.js implant, and payment skimmers on separate e-commerce checkouts. Shared infrastructure links the three chains, including tracking relays, Cloudflare Workers for configuration and gating, and skimmer exfiltration domains. [Details](https://threatlabs.netskope.com/blog/2026/12/syncpress-multi-crime-ops).

In this repository, you will find:

## IOCs

* **README.md**: All IOCs from samples analyzed by Netskope Threat Labs