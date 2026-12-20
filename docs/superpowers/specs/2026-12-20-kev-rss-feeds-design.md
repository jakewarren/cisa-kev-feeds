# KEV RSS feeds: design

## Intent

Publish two RSS feeds from CISA's Known Exploited Vulnerabilities (KEV) catalog:

| Feed file | Contains entries where |
|---|---|
| `forensic-triage.xml` | `forensicTriage` is `Yes` |
| `ransomware.xml` | `knownRansomwareCampaignUse` is `Known` |

A GitHub Actions job builds them, commits them to this repo, and GitHub Pages serves them.

Assumed purpose, not yet confirmed: hearing quickly when CISA expects a forensic check, or
links a vulnerability to ransomware.

## Goals

- An item appears when CISA turns the flag on, even if the vulnerability is already in the catalog.
- Use as little GitHub Actions time as possible.

## Non-goals

- An "all KEV" feed, per-vendor filters, email or chat alerts, a web page.

## Anti-goals

- Silently missing a late-flagged entry.
- Wiping or corrupting a feed because CISA served a bad file.
- Commits when nothing in a feed changed.

## What CISA's data shows

Source: the live file on 2026-12-20, plus a replay of 132 catalog versions published since
2026-06-01 in `cisagov/kev-data`.

| | Forensic triage | Ransomware |
|---|---|---|
| Flagged entries now | 157 | 366 |
| Flagged when first added | 120 | 1 |
| Flagged later | 3 | 40 |
| Withdrawn (flag turned off or entry removed) | 4 | 0 |

- Triage changes are counted from 2026-09-01, when the flag first appeared, already set on 38 entries.
- Nine entries are in both feeds today.
- CISA's server answers `304 Not Modified` with no body when sent `If-Modified-Since`.
  Sending its `ETag` back did not work.
- Filtering the 2 MB file took about 30 ms in Python on a busy Mac. Not yet timed on a GitHub runner.

## Approaches

1. **One Python script, standard library only. Picked.** Python 3.12 is already on the runner, XML
   handling is reliable, and the logic is easy to test. Costs a small checkout on each run.
2. **Shell and `jq` in the workflow, no checkout.** Least work per run, but the logic is hard to test,
   and `jq` was slower than Python on the same file (59 ms against 30 ms).
3. **Compiled Go program.** Likely the fastest parsing, but only tens of milliseconds are available
   to save, against compiling on every run or keeping a binary in the repo.

How the job remembers what it has published:

1. **A state file, with each feed cut to 25 items. Picked.** Feeds stay small and look like normal
   RSS feeds. Costs one more file, and triage items scroll off after about 3 to 4 weeks at the
   recent average pace.
2. **The full feed is the memory.** No extra file and nothing scrolls off, but the feeds start at 157
   and 366 items, keep growing, and changing their layout could break the memory.

## How it works

Each run:

1. Check out the repo.
2. Read `state.json`.
3. Request CISA's file with `If-Modified-Since` set to the `Last-Modified` time saved in the state.
   On `304`, stop.
4. For each feed, select every currently flagged entry. Entries already in the state keep their date.
   Entries not in it get the `Last-Modified` time of CISA's file.
5. Build each feed from its newest 25 entries, newest first, ordered by CVE ID within the same date
   so the result is always the same.
6. If a feed's items or the set of flagged entries changed, write the feeds and the state, commit
   them together and push, which makes GitHub publish the site. Otherwise write nothing.

Rules:

- **`state.json` is the memory.** It holds the `Last-Modified` time of the CISA file last committed
  and, for each feed, every flagged CVE ID with the date it was flagged. It covers all flagged
  entries, not just the 25 shown, so an entry that scrolled off never comes back as new.
- **Feeds mirror CISA's current data.** If CISA turns a flag off or removes an entry, it leaves the
  feed and the state. If the flag comes back, the item returns with a new date, though feed readers
  may hide it because its ID is the same. Edited text updates the existing item.
- **25 items per feed,** as a constant in the script. Known limit: if CISA flags more than
  25 entries between two successful runs, the rest never appear. The most in one update since June is 12.
- **The starting state uses real flag dates,** taken once from CISA's published history since June.
  Entries flagged before that use `dateAdded`. Dating everything by `dateAdded` would launch the
  ransomware feed with only 7 of the 25 most recently flagged entries.
- **Bad data stops the run.** If `count` does not match the number of entries, either filter finds
  nothing or finds fewer than half the entries it had before, a feed would not parse as XML, or `state.json` is missing or unreadable, the job fails and the published feeds stay as they were.

## What an item looks like

```
CVE-2026-146888: Mitel MiCollab OS Command Injection Vulnerability
https://nvd.nist.gov/vuln/detail/CVE-2026-146888
Fri, 18 Dec 2026 19:46:52 GMT

Mitel MiCollab contains an OS command injection vulnerability that could allow ...

Vendor/product: Mitel MiCollab
Added to KEV: 2026-12-18
Due: 2026-12-21
Forensic triage: Yes
Known ransomware use: Unknown

Notes: <CISA's notes, one part per line, links clickable>
```

The unique ID is the feed name plus the CVE ID, such as `ransomware:CVE-2026-142748`, so that someone who follows both feeds sees the entry in each. `requiredAction` is left out because it is mostly boilerplate.

## The workflow

- Runs hourly from 12:17 to 23:17 UTC. All 132 catalog versions since June were released between
  11:57 and 22:24 UTC, so this halves the runs and none of them would have waited over an hour. A
  release outside those hours waits for the next 12:17 run. Can also be started by hand.
- Runs on `ubuntu-slim` with nothing installed, and a short timeout.
- Uses the built-in token with only `contents: write`.
- Relies on the push to start the Pages publish. GitHub's docs say pushes made with the built-in
  token do not do this, but in an existing repo that pushes the same way, a publish starts
  within seconds of every run. Confirm on the first live run. If it does not happen here, request
  the publish with `POST /repos/{owner}/{repo}/pages/builds` and add `pages: write`.

## Files

- `kev_feeds.py`: the script
- `test_kev_feeds.py`: tests, standard library `unittest`
- `.github/workflows/feeds.yml`: the schedule
- `forensic-triage.xml`, `ransomware.xml`, `state.json`: written by the job
- `.nojekyll`: lets Pages serve the files without a Jekyll build
- `README.md`: text below
- `LICENSE`: GitHub's standard MIT text, with
  `Copyright (c) 2026 Jake Warren`

Tests cover: a late-flagged old entry gets a new date; existing items keep theirs; feeds stop at 25
and an entry that scrolled off does not come back; a withdrawn item leaves; unchanged data writes
nothing; bad data leaves the feeds alone; special characters survive.

## README text

Copied exactly into `README.md`:

```markdown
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
```

## Setup outside the code

- A public GitHub repo named `cisa-kev-feeds`, default branch `main`. Standard runners are free for public repos. In a private one, each hourly
  run would be billed as at least a minute, about 360 a month.
- Pages set to publish from the `main` branch, root folder.

## Done means

- Tests pass.
- Both feeds are reachable at their Pages addresses and parse as valid RSS.
- Real job times on the runner are reported for an unchanged run and a changed run.

## Left to the builder

Function layout, exact description markup, commit message wording, timeout value.
