import importlib.machinery
import importlib.util
import os
import stat
import types
import unittest

HERE = os.path.dirname(__file__)
_loader = importlib.machinery.SourceFileLoader("phenix_helper", os.path.join(HERE, "..", "helper", "phenix-helper"))
_spec = importlib.util.spec_from_loader("phenix_helper", _loader)
helper = importlib.util.module_from_spec(_spec)
_loader.exec_module(helper)


def fake_stat(uid, is_dir=True):
    mode = stat.S_IFDIR | 0o755 if is_dir else stat.S_IFREG | 0o644
    return lambda _p: types.SimpleNamespace(st_mode=mode, st_uid=uid)


class DeviceValidation(unittest.TestCase):
    def test_accepts_block_device(self):
        self.assertEqual(helper.validate_device("/dev/sda1", is_block=lambda p: True), os.path.realpath("/dev/sda1"))

    def test_rejects_path_outside_dev(self):
        with self.assertRaises(helper.HelperError):
            helper.validate_device("/etc/passwd", is_block=lambda p: True)

    def test_rejects_traversal(self):
        with self.assertRaises(helper.HelperError):
            helper.validate_device("/dev/../etc/shadow", is_block=lambda p: True)

    def test_rejects_option_injection(self):
        with self.assertRaises(helper.HelperError):
            helper.validate_device("/dev/sda;rm", is_block=lambda p: True)

    def test_rejects_non_block_file(self):
        with self.assertRaises(helper.HelperError):
            helper.validate_device("/dev/null", is_block=lambda p: False)


class OutputDirValidation(unittest.TestCase):
    def test_accepts_users_own_folder(self):
        self.assertEqual(helper.validate_output_dir("/media/ana/USB/recup", 1000, fake_stat(1000)), "/media/ana/USB/recup")

    def test_rejects_folder_of_another_user(self):
        with self.assertRaises(helper.HelperError):
            helper.validate_output_dir("/home/bob/recup", 1000, fake_stat(1001))

    def test_rejects_system_folders(self):
        for p in ("/", "/etc", "/usr/share", "/boot/x", "/var/lib/dpkg"):
            with self.assertRaises(helper.HelperError, msg=p):
                helper.validate_output_dir(p, 0, fake_stat(0))

    def test_rejects_relative_and_traversal(self):
        for p in ("recup", "/home/ana/../../etc"):
            with self.assertRaises(helper.HelperError, msg=p):
                helper.validate_output_dir(p, 1000, fake_stat(1000))


class PhotorecCommand(unittest.TestCase):
    def test_whole_space_all_files(self):
        cmd = helper.photorec_command("/dev/sdb", "/media/ana/USB/s", "wholespace", "all")
        self.assertEqual(cmd, ["/log", "/d", "/media/ana/USB/s/recup_dir", "/cmd", "/dev/sdb",
                               "partition_none,fileopt,everything,enable,wholespace,search"])

    def test_photos_only_disables_other_types(self):
        cmd = helper.photorec_command("/dev/sdb1", "/o", "wholespace", "photos")
        self.assertTrue(cmd[-1].startswith("partition_none,fileopt,everything,disable,jpg,enable,png,enable"))
        self.assertNotIn("pdf", cmd[-1])

    def test_freespace_requires_supported_filesystem(self):
        with self.assertRaises(helper.HelperError):
            helper.photorec_command("/dev/sdb1", "/o", "freespace", "all", "btrfs")
        cmd = helper.photorec_command("/dev/sdb1", "/o", "freespace", "all", "ext4")
        self.assertTrue(cmd[-1].endswith("freespace,search"))

    def test_unknown_family_rejected(self):
        with self.assertRaises(helper.HelperError):
            helper.photorec_command("/dev/sdb", "/o", "wholespace", "exe")


class Snapshots(unittest.TestCase):
    SAMPLE = """Mounted '/dev/sda2' at '/run/timeshift/12/backup'
Device : /dev/sda2
UUID   : 1b2c-33
Path   : /run/timeshift/12/backup
Mode   : RSYNC
Status : OK
2 snapshots, 41.2 GB free

Num     Name                 Tags  Description
------------------------------------------------------------------------------
0    >  2026-11-01_10-00-01  O     avant mise à jour
1    >  2026-11-20_08-00-01  D
"""

    def test_parse_list(self):
        info = helper.parse_timeshift_list(self.SAMPLE)
        self.assertEqual(info["mode"], "RSYNC")
        self.assertEqual(info["count"], 2)
        self.assertEqual(info["free"], "41.2 GB")
        self.assertEqual(info["snapshots"][0], {"num": 0, "name": "2026-11-01_10-00-01", "tags": ["O"],
                                                "description": "avant mise à jour"})
        self.assertEqual(info["snapshots"][1]["tags"], ["D"])

    def test_snapshot_name_validation(self):
        self.assertEqual(helper.validate_snapshot("2026-11-01_10-00-01"), "2026-11-01_10-00-01")
        for bad in ("2026-11-01", "../x", "2026-11-01_10-00-01 --yes"):
            with self.assertRaises(helper.HelperError):
                helper.validate_snapshot(bad)

    def test_comment_limits(self):
        with self.assertRaises(helper.HelperError):
            helper.validate_comment("x" * 121)
        with self.assertRaises(helper.HelperError):
            helper.validate_comment("a\nb")


class SmartVerdict(unittest.TestCase):
    def test_failed_disk_is_critical(self):
        self.assertEqual(helper.smart_verdict({"smart_status": {"passed": False}})["level"], "critical")

    def test_reallocated_sectors_warn(self):
        data = {"smart_status": {"passed": True},
                "ata_smart_attributes": {"table": [{"id": 5, "name": "Reallocated_Sector_Ct", "raw": {"value": 8}}]}}
        self.assertEqual(helper.smart_verdict(data)["level"], "warning")

    def test_healthy_disk(self):
        data = {"smart_status": {"passed": True}, "temperature": {"current": 38},
                "ata_smart_attributes": {"table": [{"id": 5, "name": "Reallocated_Sector_Ct", "raw": {"value": 0}}]}}
        self.assertEqual(helper.smart_verdict(data)["level"], "ok")

    def test_nvme_wear(self):
        data = {"smart_status": {"passed": True}, "nvme_smart_health_information_log": {"percentage_used": 92}}
        self.assertEqual(helper.smart_verdict(data)["level"], "warning")

    def test_hot_disk_critical_at_70(self):
        data = {"smart_status": {"passed": True}, "temperature": {"current": 70}}
        self.assertEqual(helper.smart_verdict(data)["level"], "critical")

    def test_no_smart_support(self):
        self.assertEqual(helper.smart_verdict({})["level"], "unknown")


class Invocation(unittest.TestCase):
    def test_uses_pkexec_uid(self):
        self.assertEqual(helper.invoking_uid({"PKEXEC_UID": "1000"}), 1000)


if __name__ == "__main__":
    unittest.main()
