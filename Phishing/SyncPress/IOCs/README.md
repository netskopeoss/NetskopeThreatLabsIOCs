# File hashes (SHA-256)

| Hash | Role |
|---|---|
| 2b302cca76b14583d32c6d4b2671af964f117fb66271437981a89194c2941b7e | `sys_cache.msi`, visitor-chain stage-2 installer |
| 8b1f4a6c1216a2c6d76a4fc900329e8c85ebb94d224e2deb35c00565806cca6d | Obfuscated Node.js implant inside `sys_cache.msi` |
| 42936fb36705be2d17d75ebeaa1bf9b8fa9becab0e778c6cf1d50cbd844e2e23 | Hidden VBS launcher (`run-hidden.vbs`) |
| dc50d92b98e3051e2f47b7d078604c84cc716dec3db4c5132812a024ea480218 | Site-admin phishing MSI |
| f66b83f3f8171c2b7aef73aff5e1024c357308eed1685b86f26ce2338ad79e90 | Site-admin attack-chain DGA loader |
| 086e8c50a5c63c17ea3754393ac682e9984545e6fd5ddd67c27952dd2f56eaeb | `wp-sync-api.js` v1.5.0 |
| 24b816187e0a730a1bb905e5622bea8289a80ebc4c19adeba2ca2e3ebecbeb55 | `wp-sync-api.js` v1.6.0 |
| 6da29c6ffa7a3e80b3631cdb9ef4fc9bf60564f2145b913cca60b2ee1194d7e8 | `wordpress-api-sync` `wp-api-sync.js` v1.3.2 |

# Domains

| Domain | Role |
|---|---|
| ssn-api[.]com | Earlier tracking relay (`wordpress-api-sync`) |
| cap-stat[.]pro | Tracking relay |
| obf[.]cap-stat[.]pro | Exposed JavaScript obfuscator |
| wp-patches[.]com | Site-admin phishing dropper |
| static-yotpo[.]com | Skimmer payload host; also served the site-admin phishing pages |
| leads-doubleclick[.]net | Skimmer HTTPS POST exfiltration |
| cdnjs-cloud[.]com | Skimmer WebSocket exfiltration |
| simplebutton[.]net | Variant-specific skimmer exfiltration |
| simplebuttons[.]com | Variant-specific skimmer exfiltration |
| v2-widget-zopim[.]com | Variant-specific skimmer exfiltration |
| nsdns[.]top | ClickFix lure and command host |
| querssn[.]icu | Fake CAPTCHA and MSI payload host |
| querssn[.]querssn[.]icu | Stage-2 command host |
| westynvillegasnfrs[.]workers[.]dev | Configuration worker |
| titushoustonuseh[.]workers[.]dev | Gating worker |

# IP addresses

| IP address | Role |
|---|---|
| 103.101.85[.]78 | Hosts cap-stat[.]pro and obf[.]cap-stat[.]pro; earlier ssn-api[.]com |
| 103.101.85[.]116 | cdnjs-cloud[.]com |
| 103.101.85[.]121 | leads-doubleclick[.]net |
| 103.101.85[.]222 | querssn[.]querssn[.]icu |
| 192.119.111[.]105 | cdnjs-cloud[.]com failover |
| 192.119.111[.]210 | leads-doubleclick[.]net failover |
| 5.252.119[.]157 | static-yotpo[.]com |
| 195.123.234[.]60 | Node.js implant C2, TLS 443 |

# URLs

| URL | Role |
|---|---|
| https://querssn[.]icu/license/sys_cache.msi | Visitor-chain stage-2 MSI download |
| https://querssn[.]icu/infos.php | Lure dispenser (fake Cloudflare CAPTCHA, clipboard command, Python-runtime ZIP) |
| https://querssn[.]icu/c.php | Completion-flag endpoint polled after clipboard copy |
| wss://cdnjs-cloud[.]com/web/latest | Skimmer WebSocket exfiltration |

# Host-compromise artifacts

| Indicator | Note |
|---|---|
| `C:\ProgramData\install\` | Implant install directory |
| `Advanced_install` | Scheduled task, logon and 15-minute persistence |
| `client_https_rest.pkg.cjs` | Implant entry script |
| `run-hidden.vbs` | Hidden VBS launcher |
| `wordpress-api-sync`, `wp-sync-api` | Fake plugin folders; hidden from the WordPress admin plugin list |