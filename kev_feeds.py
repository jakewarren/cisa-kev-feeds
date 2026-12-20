import gzip
import html
import json
import pathlib
import re
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime
from email.utils import format_datetime, parsedate_to_datetime

CATALOG_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
DATA_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
# shortcut: if CISA flags more than this between two successful runs, the extras never appear; raise it if that happens
MAX_ITEMS = 25

FEEDS = {
    "forensic-triage": {
        "field": "forensicTriage", "value": "Yes",
        "title": "CISA KEV: Forensic Triage Required",
        "description": "Vulnerabilities in CISA's KEV catalog that require forensic triage",
    },
    "ransomware": {
        "field": "knownRansomwareCampaignUse", "value": "Known",
        "title": "CISA KEV: Known Ransomware Use",
        "description": "Vulnerabilities in CISA's KEV catalog known to be used in ransomware campaigns",
    },
}


def describe(v):
    # one line per part of CISA's notes; escaped first, so a link must stop before an escaped quote or bracket
    notes = html.escape(re.sub(r"\s*;[\s;]*", "\n", v.get("notes", "").strip(" ;")))
    notes = re.sub(r"https?://\S+?(?=[.,)]*(?:\s|&quot;|&lt;|&gt;|$))", r'<a href="\g<0>">\g<0></a>', notes)
    notes = notes.replace("\n", "<br>")
    e = lambda key: html.escape(v.get(key, "Unknown"))
    return (f"<p>{e('shortDescription')}</p><p>Vendor/product: {e('vendorProject')} {e('product')}<br>"
            f"Added to KEV: {e('dateAdded')}<br>Due: {e('dueDate')}<br>"
            f"Forensic triage: {e('forensicTriage')}<br>Known ransomware use: {e('knownRansomwareCampaignUse')}</p>"
            f"<p>Notes: {notes}</p>")


def build(catalog, modified, flagged):
    vulns = catalog["vulnerabilities"]
    if catalog["count"] != len(vulns):
        raise ValueError("catalog count does not match its entries")
    updated = parsedate_to_datetime(modified).isoformat()
    new_flagged, feeds = {}, {}
    for name, feed in FEEDS.items():
        entries = {v["cveID"]: v for v in vulns if v.get(feed["field"]) == feed["value"]}
        if not entries or len(entries) < len(flagged[name]) / 2:
            raise ValueError(f"too few entries flagged for {name}")
        dates = {cve: flagged[name].get(cve, updated) for cve in entries}
        new_flagged[name] = dates

        rss = ET.Element("rss", version="2.0")
        channel = ET.SubElement(rss, "channel")
        for tag, text in (("title", feed["title"]), ("link", CATALOG_URL), ("description", feed["description"])):
            ET.SubElement(channel, tag).text = text
        for cve, date in sorted(dates.items(), key=lambda d: (d[1], d[0]), reverse=True)[:MAX_ITEMS]:
            v = entries[cve]
            item = ET.SubElement(channel, "item")
            ET.SubElement(item, "title").text = f"{cve}: {v['vulnerabilityName']}"
            ET.SubElement(item, "link").text = f"https://nvd.nist.gov/vuln/detail/{cve}"
            ET.SubElement(item, "guid", isPermaLink="false").text = f"{name}:{cve}"
            ET.SubElement(item, "pubDate").text = format_datetime(datetime.fromisoformat(date), usegmt=True)
            ET.SubElement(item, "description").text = describe(v)
        ET.indent(rss)
        xml = ET.tostring(rss, encoding="utf-8", xml_declaration=True)
        # ElementTree does not strip control characters that XML forbids
        feeds[name] = re.sub(rb"[\x00-\x08\x0b\x0c\x0e-\x1f]", b"", xml)
        ET.fromstring(feeds[name])  # other characters XML forbids (such as U+FFFE) must stop the run, not reach a reader
    return new_flagged, feeds


def fetch(modified):
    request = urllib.request.Request(DATA_URL, headers={"Accept-Encoding": "gzip", "If-Modified-Since": modified})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            body = response.read()
            if response.headers.get("Content-Encoding") == "gzip":
                body = gzip.decompress(body)
            return json.loads(body), response.headers["Last-Modified"]
    except urllib.error.HTTPError as error:
        if error.code == 304:
            return None
        raise


def main():
    state_file = pathlib.Path("state.json")
    state = json.loads(state_file.read_text())
    fetched = fetch(state["last_modified"])
    if fetched is None:
        print("not modified")
        return
    catalog, modified = fetched
    flagged, feeds = build(catalog, modified, state["flagged"])
    files = {pathlib.Path(f"{name}.xml"): xml for name, xml in feeds.items()}
    if flagged == state["flagged"] and all(path.exists() and path.read_bytes() == xml for path, xml in files.items()):
        print("no feed changes")
        return
    for path, xml in files.items():
        path.write_bytes(xml)
    state_file.write_text(json.dumps({"last_modified": modified, "flagged": flagged}, indent=2) + "\n")
    print("feeds updated")


if __name__ == "__main__":
    main()
