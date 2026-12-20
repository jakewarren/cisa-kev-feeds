# cisa-kev-feeds

[![MIT License](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](https://github.com/jakewarren/cisa-kev-feeds/blob/main/LICENSE)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg?style=shields)](https://makeapullrequest.com)

[![Forensic triage RSS](https://img.shields.io/badge/rss-forensic%20triage-F88900?style=for-the-badge&logo=rss&logoColor=white)](https://jakewarren.github.io/cisa-kev-feeds/forensic-triage.xml)

[![Ransomware RSS](https://img.shields.io/badge/rss-ransomware-F88900?style=for-the-badge&logo=rss&logoColor=white)](https://jakewarren.github.io/cisa-kev-feeds/ransomware.xml)

This project generates RSS feeds from CISA's [Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog):

- [Forensic triage](https://jakewarren.github.io/cisa-kev-feeds/forensic-triage.xml): vulnerabilities CISA marks as requiring forensic triage
- [Ransomware](https://jakewarren.github.io/cisa-kev-feeds/ransomware.xml): vulnerabilities CISA marks as known to be used in ransomware campaigns

Each feed lists the 25 most recently flagged vulnerabilities, including older ones that CISA flags after adding them to the catalog. The catalog is checked hourly from 12:17 to 23:17 UTC, the hours when CISA publishes updates.

## License

While this code is licensed under the MIT license, the underlying data comes from CISA, which distributes it under [CC0 1.0](https://www.cisa.gov/sites/default/files/licenses/kev/license.txt). This project is not affiliated with or endorsed by CISA.
