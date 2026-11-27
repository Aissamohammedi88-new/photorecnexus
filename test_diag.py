import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "diag"))
import phenix_diag as d  # noqa: E402


class Usage(unittest.TestCase):
    def test_thresholds(self):
        self.assertIsNone(d.analyse_usage("/", 84.9))
        self.assertEqual(d.analyse_usage("/", 85)["severity"], "warning")
        self.assertEqual(d.analyse_usage("/", 95)["severity"], "critical")


class Memory(unittest.TestCase):
    def test_parse_meminfo(self):
        m = d.parse_meminfo("MemTotal:       16000000 kB\nMemAvailable:    800000 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n")
        self.assertEqual(m["total"], 16000000 * 1024)
        self.assertEqual(m["available"], 800000 * 1024)

    def test_low_memory_levels(self):
        base = {"swapTotal": 1, "swapFree": 1}
        sev = [f["severity"] for f in d.analyse_memory({**base, "total": 100, "available": 4})]
        self.assertIn("critical", sev)
        sev = [f["severity"] for f in d.analyse_memory({**base, "total": 100, "available": 10})]
        self.assertEqual(sev, ["warning"])


class Journal(unittest.TestCase):
    def test_io_errors_are_critical_and_counted(self):
        entries = [{"MESSAGE": "blk_update_request: I/O error, dev sda, sector 1"}] * 3
        out = d.analyse_journal(entries)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["severity"], "critical")
        self.assertTrue(out[0]["detail"].startswith("3 occurrence"))

    def test_binary_message(self):
        out = d.analyse_journal([{"MESSAGE": list(b"Out of memory: Killed process 42")}])
        self.assertEqual(out[0]["category"], "memory")

    def test_unrelated_messages_ignored(self):
        self.assertEqual(d.analyse_journal([{"MESSAGE": "bluetooth: hci0 ok"}]), [])


class Packages(unittest.TestCase):
    def test_half_installed_detected(self):
        out = d.parse_dpkg_status("ii  bash\niF  firefox\nrc  oldpkg\niU  vlc\n")
        self.assertEqual([b["package"] for b in out], ["firefox", "vlc"])


class Score(unittest.TestCase):
    def test_score_weights(self):
        f = [{"severity": "critical"}, {"severity": "warning"}, {"severity": "info"}]
        self.assertEqual(d.compute_score(f), 100 - 25 - 8 - 2)
        self.assertEqual(d.compute_score([{"severity": "critical"}] * 5), 0)


if __name__ == "__main__":
    unittest.main()
