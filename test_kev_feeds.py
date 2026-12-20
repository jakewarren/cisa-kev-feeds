import contextlib
import gzip
import io
import json
import pathlib
import tempfile
import unittest
import urllib.error
import xml.etree.ElementTree as ET
from unittest import mock

import kev_feeds

NOW = "Fri, 18 Dec 2026 19:46:52 GMT"
OLD_HTTP = "Fri, 18 Dec 2026 00:00:00 GMT"
NOW_ISO = "2026-12-18T19:46:52+00:00"
OLD_ISO = "2026-12-17T10:00:00+00:00"
NONE = {"forensic-triage": {}, "ransomware": {}}


def vuln(n, **changes):
    return {
        "cveID": f"CVE-2026-{n}", "vendorProject": "Acme", "product": "Widget",
        "vulnerabilityName": "Acme Widget Flaw", "dateAdded": "2026-12-01",
        "shortDescription": "A flaw.", "requiredAction": "Patch.", "dueDate": "2026-12-04",
        "knownRansomwareCampaignUse": "Known", "forensicTriage": "Yes",
        "notes": "https://example.com/a; https://example.com/b ; See (https://example.com/c).",
    } | changes


def catalog(*vulns):
    return {"count": len(vulns), "vulnerabilities": list(vulns)}


def items(xml):
    return [{e.tag: e.text for e in item} for item in ET.fromstring(xml).iter("item")]


class BuildTest(unittest.TestCase):
    def test_new_entry_is_dated_by_the_update_that_flagged_it(self):
        flagged, feeds = kev_feeds.build(catalog(vuln(1000)), NOW, NONE)
        dates = {"CVE-2026-1000": NOW_ISO}
        self.assertEqual(flagged, {"forensic-triage": dates, "ransomware": dates})
        item = items(feeds["forensic-triage"])[0]
        self.assertEqual(item["title"], "CVE-2026-1000: Acme Widget Flaw")
        self.assertEqual(item["link"], "https://nvd.nist.gov/vuln/detail/CVE-2026-1000")
        self.assertEqual(item["guid"], "forensic-triage:CVE-2026-1000")
        self.assertEqual(item["pubDate"], NOW)

    def test_late_flagged_entry_is_new_and_others_keep_their_date(self):
        before = {name: {"CVE-2026-1001": OLD_ISO} for name in ("forensic-triage", "ransomware")}
        _, feeds = kev_feeds.build(catalog(vuln(1001), vuln(1000, dateAdded="2021-11-03")), NOW, before)
        for name, xml in feeds.items():
            self.assertEqual([(i["guid"], i["pubDate"]) for i in items(xml)],
                             [(f"{name}:CVE-2026-1000", NOW), (f"{name}:CVE-2026-1001", "Thu, 17 Dec 2026 10:00:00 GMT")])

    def test_feed_stops_at_25_and_scrolled_off_entries_stay_off(self):
        full = catalog(*(vuln(n) for n in range(1000, 1030)))
        flagged, feeds = kev_feeds.build(full, NOW, NONE)
        self.assertEqual(len(flagged["ransomware"]), 30)
        self.assertEqual([i["guid"] for i in items(feeds["ransomware"])],
                         [f"ransomware:CVE-2026-{n}" for n in range(1029, 1004, -1)])
        self.assertEqual(kev_feeds.build(full, NOW, flagged), (flagged, feeds))

    def test_withdrawn_entry_leaves_feed_and_state(self):
        before = {name: {"CVE-2026-1000": OLD_ISO, "CVE-2026-1001": OLD_ISO}
                  for name in ("forensic-triage", "ransomware")}
        flagged, feeds = kev_feeds.build(catalog(vuln(1000), vuln(1001, forensicTriage="No")), NOW, before)
        self.assertEqual(list(flagged["forensic-triage"]), ["CVE-2026-1000"])
        self.assertEqual(len(items(feeds["forensic-triage"])), 1)
        self.assertEqual(len(items(feeds["ransomware"])), 2)
        withdrawn = next(i for i in items(feeds["ransomware"]) if i["guid"].endswith("CVE-2026-1001"))
        self.assertIn("Forensic triage: No<br>Known ransomware use: Known</p>", withdrawn["description"])

    def test_catalog_missing_most_flags_is_refused(self):
        before = {name: {f"CVE-2026-{n}": OLD_ISO for n in range(1000, 1004)} for name in NONE}
        weakened = [vuln(1000)] + [vuln(n, forensicTriage="No") for n in range(1001, 1004)]
        with self.assertRaises(ValueError):
            kev_feeds.build(catalog(*weakened), NOW, before)

    def test_special_characters_survive(self):
        v = vuln(1000, vulnerabilityName='A <b> & "c"', shortDescription="x < y & z\x0b",
                 vendorProject="<b>Acme</b>", notes='Fix <b>now</b>; see "https://example.com/?a=1&b=2"')
        item = items(kev_feeds.build(catalog(v), NOW, NONE)[1]["ransomware"])[0]
        self.assertEqual(item["title"], 'CVE-2026-1000: A <b> & "c"')
        self.assertIn("<p>x &lt; y &amp; z</p>", item["description"])
        self.assertIn("Vendor/product: &lt;b&gt;Acme&lt;/b&gt; Widget<br>", item["description"])
        self.assertIn('Notes: Fix &lt;b&gt;now&lt;/b&gt;<br>see &quot;<a href="https://example.com/?a=1&amp;b=2">'
                      'https://example.com/?a=1&amp;b=2</a>&quot;</p>', item["description"])

    def test_notes_are_shown_with_clickable_links(self):
        text = items(kev_feeds.build(catalog(vuln(1000)), NOW, NONE)[1]["ransomware"])[0]["description"]
        for letter in "abc":
            self.assertIn(f'<a href="https://example.com/{letter}">https://example.com/{letter}</a>', text)
        self.assertIn('<p>Notes: <a href="https://example.com/a">https://example.com/a</a><br>'
                      '<a href="https://example.com/b">https://example.com/b</a><br>'
                      'See (<a href="https://example.com/c">https://example.com/c</a>).</p>', text)

    def test_optional_fields_can_be_missing(self):
        sparse = vuln(1001)
        del sparse["notes"], sparse["knownRansomwareCampaignUse"]
        _, feeds = kev_feeds.build(catalog(vuln(1000), sparse), NOW, NONE)
        self.assertEqual(len(items(feeds["forensic-triage"])), 2)
        self.assertEqual(len(items(feeds["ransomware"])), 1)

    def test_bad_catalog_is_refused(self):
        with self.assertRaises(ValueError):
            kev_feeds.build(catalog(vuln(1000)) | {"count": 2}, NOW, NONE)
        with self.assertRaises(ValueError):
            kev_feeds.build(catalog(vuln(1000, forensicTriage="No")), NOW, NONE)

    def test_feed_that_would_not_parse_is_refused(self):
        with self.assertRaises(ET.ParseError):
            kev_feeds.build(catalog(vuln(1000, shortDescription="x\ufffey")), NOW, NONE)


LATER = "Sat, 19 Dec 2026 08:00:00 GMT"


class Response(io.BytesIO):
    headers = {"Last-Modified": NOW, "Content-Encoding": "gzip"}


class FetchTest(unittest.TestCase):
    def test_reads_gzipped_catalog(self):
        body = gzip.compress(json.dumps(catalog(vuln(1000))).encode())
        with mock.patch("urllib.request.urlopen", return_value=Response(body)):
            self.assertEqual(kev_feeds.fetch(LATER), (catalog(vuln(1000)), NOW))

    def test_not_modified(self):
        reply = urllib.error.HTTPError("", 304, "Not Modified", {}, None)
        self.addCleanup(reply.close)
        with mock.patch("urllib.request.urlopen", side_effect=reply) as urlopen:
            self.assertIsNone(kev_feeds.fetch(NOW))
        self.assertEqual(urlopen.call_args.args[0].get_header("If-modified-since"), NOW)

    def test_server_error_and_html_page_are_failures(self):
        reply = urllib.error.HTTPError("", 503, "Unavailable", {}, None)
        self.addCleanup(reply.close)
        with mock.patch("urllib.request.urlopen", side_effect=reply), self.assertRaises(urllib.error.HTTPError):
            kev_feeds.fetch(LATER)
        page = Response(gzip.compress(b"<html>Sorry</html>"))
        with mock.patch("urllib.request.urlopen", return_value=page), self.assertRaises(ValueError):
            kev_feeds.fetch(LATER)


class MainTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.enterContext(contextlib.chdir(folder.name))
        pathlib.Path("state.json").write_text(json.dumps({"last_modified": OLD_HTTP, "flagged": NONE}))
        self.run_main((catalog(vuln(1000)), NOW))

    def run_main(self, fetched):
        with mock.patch.object(kev_feeds, "fetch", return_value=fetched) as fetch:
            kev_feeds.main()
        return fetch

    def files(self):
        return {p.name: p.read_bytes() for p in pathlib.Path().iterdir()}

    def test_unchanged_data_writes_nothing(self):
        before = self.files()
        self.run_main(None).assert_called_once_with(NOW)
        self.run_main((catalog(vuln(1000), vuln(1001, forensicTriage="No", knownRansomwareCampaignUse="Unknown")), LATER))
        self.assertEqual(self.files(), before)

    def test_edited_text_updates_the_item(self):
        self.run_main((catalog(vuln(1000, dueDate="2027-01-31")), LATER))
        self.assertIn(b"2027-01-31", self.files()["ransomware.xml"])
        self.assertEqual(json.loads(self.files()["state.json"])["last_modified"], LATER)

    def test_bad_catalog_or_state_leaves_files_alone(self):
        before = self.files()
        with self.assertRaises(ValueError):
            self.run_main((catalog(vuln(1000)) | {"count": 9}, LATER))
        self.assertEqual(self.files(), before)
        pathlib.Path("state.json").write_text("{oops")
        before = self.files()
        with self.assertRaises(ValueError):
            self.run_main((catalog(vuln(1000)), LATER))
        self.assertEqual(self.files(), before)
        pathlib.Path("state.json").unlink()
        with self.assertRaises(FileNotFoundError):
            self.run_main((catalog(vuln(1000)), LATER))

    def test_missing_feed_file_is_written_again(self):
        before = self.files()
        pathlib.Path("ransomware.xml").unlink()
        self.run_main((catalog(vuln(1000)), NOW))
        self.assertEqual(self.files(), before)

    def test_change_outside_the_shown_items_is_remembered(self):
        self.run_main((catalog(*(vuln(n) for n in range(1000, 1030))), LATER))
        self.run_main((catalog(*(vuln(n) for n in range(1001, 1030))), LATER))
        self.assertNotIn("CVE-2026-1000", self.files()["state.json"].decode())
