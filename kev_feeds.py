import html
import re
import xml.etree.ElementTree as ET
from datetime import datetime
from email.utils import format_datetime, parsedate_to_datetime

CATALOG_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
# shortcut: if one CISA update flags more than this, the extras never appear; raise it if that happens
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
    links = [u.rstrip(".,)") for u in re.findall(r'https?://[^\s;"<>]+', v.get("notes", ""))]
    refs = "<br>".join(f'<a href="{html.escape(u)}">{html.escape(u)}</a>' for u in links)
    e = lambda key: html.escape(v.get(key, "Unknown"))
    return (f"<p>{e('shortDescription')}</p><p>Vendor/product: {e('vendorProject')} {e('product')}<br>"
            f"Added to KEV: {e('dateAdded')}<br>Due: {e('dueDate')}<br>"
            f"Forensic triage: {e('forensicTriage')}<br>Known ransomware use: {e('knownRansomwareCampaignUse')}<br>"
            f"References: {refs}</p>")


def build(catalog, modified, flagged):
    vulns = catalog["vulnerabilities"]
    if catalog["count"] != len(vulns):
        raise ValueError("catalog count does not match its entries")
    now = parsedate_to_datetime(modified).isoformat()
    new_flagged, feeds = {}, {}
    for name, feed in FEEDS.items():
        entries = {v["cveID"]: v for v in vulns if v.get(feed["field"]) == feed["value"]}
        if not entries:
            raise ValueError(f"no entries flagged for {name}")
        dates = {cve: flagged[name].get(cve, now) for cve in entries}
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
            ET.SubElement(item, "guid", isPermaLink="false").text = cve
            ET.SubElement(item, "pubDate").text = format_datetime(datetime.fromisoformat(date), usegmt=True)
            ET.SubElement(item, "description").text = describe(v)
        ET.indent(rss)
        xml = ET.tostring(rss, encoding="utf-8", xml_declaration=True)
        # ElementTree does not strip control characters that XML forbids
        feeds[name] = re.sub(rb"[\x00-\x08\x0b\x0c\x0e-\x1f]", b"", xml)
    return new_flagged, feeds
