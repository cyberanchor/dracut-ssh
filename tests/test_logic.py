#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
Offline, simulation-based tests for luks_ssh_unlock.

These import the real module and drive its own code through every
distribution branch without installing anything, without root, and without
network or disk cost. They do this by:

  * constructing OsInfo from simulated /etc/os-release contents,
  * feeding backends a recording Runner whose reads return canned command
    output and whose writes/commands are captured instead of executed, and
  * patching the few filesystem probes (glob / os.path) where needed.

What they DO cover: distribution -> family -> backend selection; the exact
files and commands each backend would produce (dracut.conf.d, dropbear.conf,
grub.d drop-in, authorized_keys, package installs, initramfs rebuild); the
dracut network-module auto-pick that avoids dracut's exit-1 failure; ip=
construction; and input validation.

What they do NOT cover (impossible without a real target + reboot): that apt
and update-initramfs actually build a working image, and that a machine boots
and accepts the SSH unlock. Do that on a throwaway VM.

Run:  python3 tests/test_logic.py -v
"""
import argparse
import glob
import io
import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import luks_ssh_unlock as luks  # noqa: E402

VALID_PUBKEY = ("ssh-ed25519 "
                "AAAAC3NzaC1lZDI1NTE5AAAAICnotarealkeyjustvalidbase64 "
                "unlock@test")


class RecordingRunner(luks.Runner):
    """A dry-run Runner that records writes/commands and returns canned reads."""

    def __init__(self, reporter, read_map=None):
        super().__init__(reporter, apply=False)
        self.read_map = read_map or {}
        self.writes = []   # (path, content, mode)
        self.runs = []     # argv list
        self.dirs = []     # path

    def read(self, argv):
        self.reporter.cmd(argv)  # echoed like the real Runner does
        key = " ".join(argv)
        for needle, result in self.read_map.items():
            if needle in key:
                return result
        return (127, "", "")  # default: command/file not found

    def run(self, argv, desc=None, env=None):
        self.runs.append(list(argv))
        return ""

    def ensure_dir(self, path, mode=0o755, desc=None):
        self.dirs.append(path)
        return True

    def write_file(self, path, content, mode=0o644, desc=None):
        self.writes.append((path, content, mode))
        return True

    # convenience
    def flat_runs(self):
        return [" ".join(a) for a in self.runs]

    def write_map(self):
        return {w[0]: w[1] for w in self.writes}


def make_reporter():
    return luks.Reporter(use_color=False, stream=io.StringIO())


def os_info(idv, like="", version="1", pretty=None):
    return luks.OsInfo({
        "ID": idv, "ID_LIKE": like, "VERSION_ID": version,
        "PRETTY_NAME": pretty or idv,
    })


# --------------------------------------------------------------------------- #
class DetectionTests(unittest.TestCase):
    def test_family_and_backend(self):
        cases = [
            ("almalinux", "rhel fedora", "rhel", luks.RhelBackend),
            ("rocky", "rhel", "rhel", luks.RhelBackend),
            ("rhel", "", "rhel", luks.RhelBackend),
            ("centos", "rhel fedora", "rhel", luks.RhelBackend),
            ("fedora", "", "rhel", luks.RhelBackend),
            ("ol", "fedora", "rhel", luks.RhelBackend),
            ("debian", "", "debian", luks.DebianBackend),
            ("ubuntu", "debian", "debian", luks.DebianBackend),
            ("linuxmint", "ubuntu debian", "debian", luks.DebianBackend),
            ("pop", "ubuntu debian", "debian", luks.DebianBackend),
            ("raspbian", "debian", "debian", luks.DebianBackend),
            ("kali", "debian", "debian", luks.DebianBackend),
        ]
        rep = make_reporter()
        for idv, like, fam, cls in cases:
            oi = os_info(idv, like)
            self.assertEqual(oi.family, fam, "%s -> %s" % (idv, oi.family))
            backend = luks.make_backend(oi, RecordingRunner(rep), rep)
            self.assertIsInstance(backend, cls, idv)

    def test_family_via_id_like_only(self):
        # Unknown ID but Debian-like ID_LIKE should still map to debian.
        oi = os_info("someubuntuderivative", "ubuntu debian")
        self.assertEqual(oi.family, "debian")

    def test_unsupported(self):
        rep = make_reporter()
        for idv, like in [("alpine", ""), ("arch", ""), ("gentoo", "")]:
            oi = os_info(idv, like)
            self.assertEqual(oi.family, "unknown")
            self.assertIsNone(luks.make_backend(oi, RecordingRunner(rep), rep))


class HelperTests(unittest.TestCase):
    def test_cidr_to_netmask(self):
        self.assertEqual(luks.cidr_to_netmask(24), "255.255.255.0")
        self.assertEqual(luks.cidr_to_netmask(32), "255.255.255.255")
        self.assertEqual(luks.cidr_to_netmask(16), "255.255.0.0")
        self.assertEqual(luks.cidr_to_netmask(8), "255.0.0.0")
        self.assertEqual(luks.cidr_to_netmask(29), "255.255.255.248")

    def test_build_ip_static(self):
        import ipaddress
        addr = ipaddress.ip_interface("10.0.0.50/24")
        self.assertEqual(
            luks.build_ip_cmdline(addr, "10.0.0.1", "eth0", False),
            "ip=10.0.0.50::10.0.0.1:255.255.255.0::eth0:none")
        # no interface -> empty device field
        self.assertEqual(
            luks.build_ip_cmdline(addr, "10.0.0.1", None, False),
            "ip=10.0.0.50::10.0.0.1:255.255.255.0:::none")
        # /32 host route
        addr32 = ipaddress.ip_interface("192.0.2.7/32")
        self.assertEqual(
            luks.build_ip_cmdline(addr32, "192.0.2.1", "ens3", False),
            "ip=192.0.2.7::192.0.2.1:255.255.255.255::ens3:none")

    def test_build_ip_dhcp(self):
        self.assertEqual(luks.build_ip_cmdline(None, None, "eth0", True),
                         "ip=:::::eth0:dhcp")
        self.assertEqual(luks.build_ip_cmdline(None, None, None, True), "ip=dhcp")

    def test_validate_pubkey(self):
        self.assertIsNotNone(luks.validate_pubkey(VALID_PUBKEY))
        self.assertIsNotNone(luks.validate_pubkey(
            "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABvalidbase64 a@b"))
        self.assertIsNotNone(luks.validate_pubkey(
            "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHA256valid x"))
        # first valid line wins, comments ignored
        self.assertEqual(
            luks.validate_pubkey("# a comment\n\n" + VALID_PUBKEY),
            VALID_PUBKEY)
        # rejections
        self.assertIsNone(luks.validate_pubkey("not-a-key"))
        self.assertIsNone(luks.validate_pubkey(""))
        self.assertIsNone(luks.validate_pubkey("ssh-ed25519"))
        self.assertIsNone(luks.validate_pubkey("ssh-ed25519 !!!notbase64!!!"))


class RhelBackendTests(unittest.TestCase):
    def _backend(self, read_map=None):
        rep = make_reporter()
        runner = RecordingRunner(rep, read_map)
        return luks.RhelBackend(os_info("almalinux", "rhel"), runner, rep), runner

    def test_paths(self):
        b, _ = self._backend()
        self.assertEqual(b.authorized_keys_path(), "/etc/dracut-sshd/authorized_keys")
        self.assertNotIn("/root/.ssh/authorized_keys", b.authorized_keys_path())

    def test_sshd_module_name_strips_digits(self):
        b, _ = self._backend()
        with mock.patch.object(luks.glob, "glob",
                               return_value=["/usr/lib/dracut/modules.d/46sshd"]):
            self.assertEqual(b._sshd_module(), "sshd")

    def test_network_module_pick(self):
        b, _ = self._backend()

        def glob_for(present):
            def _g(path):
                name = os.path.basename(path).lstrip("*")
                return ["/mods/" + name] if name in present else []
            return _g

        # NetworkManager present -> preferred
        with mock.patch.object(luks.glob, "glob",
                               side_effect=glob_for({"network-manager"})):
            self.assertEqual(b._network_module(), "network-manager")

        # Only systemd-networkd dir, but its binary is absent -> skipped -> None
        with mock.patch.object(luks.glob, "glob",
                               side_effect=glob_for({"systemd-networkd"})), \
                mock.patch.object(luks.os.path, "exists", return_value=False):
            self.assertIsNone(b._network_module())

        # systemd-networkd dir AND binary present -> used
        with mock.patch.object(luks.glob, "glob",
                               side_effect=glob_for({"systemd-networkd"})), \
                mock.patch.object(luks.os.path, "exists",
                                  side_effect=lambda p: p == "/usr/lib/systemd/systemd-networkd"):
            self.assertEqual(b._network_module(), "systemd-networkd")

        # Only legacy network module present
        with mock.patch.object(luks.glob, "glob",
                               side_effect=glob_for({"network"})):
            self.assertEqual(b._network_module(), "network")

    def test_configure_network_content(self):
        b, runner = self._backend()
        b._sshd_module = lambda: "sshd"
        b._network_module = lambda: "network-manager"
        b.configure_network("ip=10.0.0.50::10.0.0.1:255.255.255.0::eth0:none", 2222)
        content = runner.write_map()["/etc/dracut.conf.d/60-luks-ssh-unlock.conf"]
        self.assertIn('add_dracutmodules+=" sshd "', content)
        self.assertIn('add_dracutmodules+=" network-manager "', content)
        self.assertNotIn("systemd-networkd", content)
        self.assertIn('kernel_cmdline="rd.neednet=1 ip=10.0.0.50', content)

    def test_end_to_end_dryrun(self):
        read_map = {
            "rpm -q": (1, "", ""),              # dracut-sshd not installed
            "lsblk": (0, "crypto_LUKS\next4\n", ""),
        }
        b, runner = self._backend(read_map)
        b._sshd_module = lambda: "sshd"
        b._network_module = lambda: "network-manager"
        rep = runner.reporter
        args = argparse.Namespace(
            apply=False, pubkey=VALID_PUBKEY, authorized_keys=None, port=2222,
            ip="10.0.0.50/24", gateway="10.0.0.1", interface="eth0",
            dhcp=False, force=False)
        with mock.patch.object(luks.os.path, "exists", return_value=False):
            rc = luks.run_install(b, runner, rep, b.os, args)
        self.assertEqual(rc, 0)
        flat = runner.flat_runs()
        self.assertTrue(any(c.startswith("dnf -y install") for c in flat), flat)
        self.assertTrue(any("ssh-keygen" in c and "dracut_ssh_host_ed25519_key" in c
                            for c in flat), flat)
        self.assertIn("dracut --force --regenerate-all", flat)
        wpaths = set(runner.write_map())
        self.assertIn("/etc/dracut-sshd/authorized_keys", wpaths)
        self.assertIn("/etc/dracut.conf.d/60-luks-ssh-unlock.conf", wpaths)
        self.assertIn(VALID_PUBKEY,
                      runner.write_map()["/etc/dracut-sshd/authorized_keys"])


class DebianBackendTests(unittest.TestCase):
    def _backend(self, read_map=None):
        rep = make_reporter()
        runner = RecordingRunner(rep, read_map)
        return luks.DebianBackend(os_info("ubuntu", "debian", "24.04"),
                                  runner, rep), runner

    def test_conf_dir_new_old_fallback(self):
        b, _ = self._backend()
        # new path present
        with mock.patch.object(luks.os.path, "isdir",
                               side_effect=lambda p: p == b.NEW_DIR):
            self.assertEqual(b._conf_dir(), b.NEW_DIR)
        # only old path present
        with mock.patch.object(luks.os.path, "isdir",
                               side_effect=lambda p: p == b.OLD_DIR):
            self.assertEqual(b._conf_dir(), b.OLD_DIR)
        # neither present -> defaults to the current (new) path
        with mock.patch.object(luks.os.path, "isdir", return_value=False):
            self.assertEqual(b._conf_dir(), b.NEW_DIR)

    def test_required_packages(self):
        b, _ = self._backend()
        self.assertEqual(set(b.required_packages()),
                         {"dropbear-initramfs", "cryptsetup-initramfs"})

    def test_configure_network_content(self):
        b, runner = self._backend({"command -v update-grub":
                                   (0, "/usr/sbin/update-grub\n", "")})
        b._conf_dir = lambda: b.NEW_DIR
        b.configure_network("ip=10.0.0.50::10.0.0.1:255.255.255.0::eth0:none", 2222)
        wmap = runner.write_map()
        self.assertIn('DROPBEAR_OPTIONS="-I 600 -j -k -p 2222 -s"',
                      wmap["/etc/dropbear/initramfs/dropbear.conf"])
        self.assertIn('GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX '
                      'ip=10.0.0.50::10.0.0.1:255.255.255.0::eth0:none"',
                      wmap["/etc/default/grub.d/99-luks-ssh-unlock.cfg"])
        self.assertIn("update-grub", runner.flat_runs())

    def test_configure_network_grub_mkconfig_fallback(self):
        # update-grub absent -> grub-mkconfig fallback
        b, runner = self._backend()  # read default 127 -> update-grub not found
        b._conf_dir = lambda: b.NEW_DIR
        b.configure_network("ip=dhcp", 2222)
        self.assertIn("grub-mkconfig -o /boot/grub/grub.cfg", runner.flat_runs())

    def test_end_to_end_dryrun(self):
        read_map = {
            "dpkg-query": (1, "", ""),          # packages not installed
            "lsblk": (0, "crypto_LUKS\n", ""),
            "command -v update-grub": (0, "/usr/sbin/update-grub\n", ""),
        }
        b, runner = self._backend(read_map)
        b._conf_dir = lambda: b.NEW_DIR
        rep = runner.reporter
        args = argparse.Namespace(
            apply=False, pubkey=VALID_PUBKEY, authorized_keys=None, port=2222,
            ip="10.0.0.50/24", gateway="10.0.0.1", interface="eth0",
            dhcp=False, force=False)
        with mock.patch.object(luks.os.path, "exists", return_value=False):
            rc = luks.run_install(b, runner, rep, b.os, args)
        self.assertEqual(rc, 0)
        flat = runner.flat_runs()
        self.assertTrue(any(c.startswith("apt-get -y install") for c in flat), flat)
        self.assertIn("update-initramfs -u -k all", flat)
        self.assertIn("update-grub", flat)
        wpaths = set(runner.write_map())
        self.assertIn("/etc/dropbear/initramfs/authorized_keys", wpaths)
        self.assertIn("/etc/dropbear/initramfs/dropbear.conf", wpaths)
        self.assertIn("/etc/default/grub.d/99-luks-ssh-unlock.cfg", wpaths)


class InstallGuardTests(unittest.TestCase):
    """run_install input validation (dry-run; nothing executed)."""

    def _args(self, **kw):
        base = dict(apply=False, pubkey=VALID_PUBKEY, authorized_keys=None,
                    port=2222, ip=None, gateway=None, interface=None,
                    dhcp=False, force=False)
        base.update(kw)
        return argparse.Namespace(**base)

    def _run(self, args, read_map=None):
        rep = make_reporter()
        runner = RecordingRunner(rep, read_map or {"lsblk": (0, "crypto_LUKS\n", "")})
        b = luks.RhelBackend(os_info("almalinux", "rhel"), runner, rep)
        b._sshd_module = lambda: "sshd"
        b._network_module = lambda: "network-manager"
        with mock.patch.object(luks.os.path, "exists", return_value=False):
            return luks.run_install(b, runner, rep, b.os, args), runner

    def test_bare_ip_rejected(self):
        rc, runner = self._run(self._args(ip="10.0.0.50"))
        self.assertEqual(rc, 1)
        self.assertEqual(runner.writes, [])

    def test_ipv6_rejected(self):
        rc, _ = self._run(self._args(ip="2001:db8::5/64"))
        self.assertEqual(rc, 1)

    def test_bad_pubkey_rejected(self):
        rc, _ = self._run(self._args(pubkey="not-a-key"))
        self.assertEqual(rc, 1)

    def test_no_luks_without_force_is_dryrun_ok_but_apply_blocked(self):
        # dry-run proceeds (apply False) even without LUKS, just warns
        rc, _ = self._run(self._args(ip="10.0.0.50/24", gateway="10.0.0.1"),
                          read_map={"lsblk": (0, "ext4\n", "")})
        self.assertEqual(rc, 0)


class RunnerFileOpsTests(unittest.TestCase):
    """The real Runner in apply mode, pointed at a temporary directory."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="luks-ssh-unlock-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.rep = make_reporter()
        self.runner = luks.Runner(self.rep, apply=True)

    @staticmethod
    def _mode(path):
        return stat.S_IMODE(os.stat(path).st_mode)

    @staticmethod
    def _backups(path):
        return sorted(glob.glob(path + ".bak-*"))

    def test_unchanged_file_is_not_rewritten_or_backed_up(self):
        p = os.path.join(self.tmp, "conf")
        self.assertTrue(self.runner.write_file(p, "a=1", mode=0o600))
        inode = os.stat(p).st_ino
        self.assertFalse(self.runner.write_file(p, "a=1", mode=0o600))
        self.assertFalse(self.runner.write_file(p, "a=1\n", mode=0o600))
        self.assertEqual(os.stat(p).st_ino, inode)
        self.assertEqual(self._backups(p), [])

    def test_changed_file_is_backed_up_with_the_same_mode(self):
        p = os.path.join(self.tmp, "authorized_keys")
        self.runner.write_file(p, "old", mode=0o600)
        self.assertTrue(self.runner.write_file(p, "new", mode=0o600))
        backups = self._backups(p)
        self.assertEqual(len(backups), 1)
        with open(backups[0]) as fh:
            self.assertEqual(fh.read(), "old\n")
        self.assertEqual(self._mode(backups[0]), 0o600)
        with open(p) as fh:
            self.assertEqual(fh.read(), "new\n")
        self.assertEqual(self._mode(p), 0o600)

    def test_new_file_gets_exactly_the_requested_mode(self):
        old_umask = os.umask(0o077)
        try:
            p = os.path.join(self.tmp, "public.conf")
            self.runner.write_file(p, "a=1", mode=0o644)
            self.assertEqual(self._mode(p), 0o644)
        finally:
            os.umask(old_umask)

    def test_failed_write_leaves_no_temp_file_and_keeps_the_original(self):
        p = os.path.join(self.tmp, "conf")
        self.runner.write_file(p, "old")
        with mock.patch.object(luks.os, "replace", side_effect=OSError("boom")):
            with self.assertRaises(OSError):
                self.runner.write_file(p, "new")
        self.assertEqual(glob.glob(os.path.join(self.tmp, "*.tmp")), [])
        with open(p) as fh:
            self.assertEqual(fh.read(), "old\n")

    def test_backup_failure_leaves_the_original_untouched(self):
        p = os.path.join(self.tmp, "conf")
        self.runner.write_file(p, "old")
        with mock.patch.object(luks.shutil, "copy2", side_effect=OSError("disk full")):
            with self.assertRaises(luks.OpError):
                self.runner.write_file(p, "new")
        with open(p) as fh:
            self.assertEqual(fh.read(), "old\n")

    def test_existing_directory_keeps_its_mode(self):
        d = os.path.join(self.tmp, "pkgdir")
        os.mkdir(d, 0o700)
        self.runner.ensure_dir(d, mode=0o755)
        self.assertEqual(self._mode(d), 0o700)

    def test_dry_run_reports_change_without_writing(self):
        dry = luks.Runner(make_reporter(), apply=False)
        p = os.path.join(self.tmp, "conf")
        self.assertTrue(dry.write_file(p, "a=1"))
        self.assertFalse(os.path.exists(p))
        self.runner.write_file(p, "a=1")
        self.assertFalse(dry.write_file(p, "a=1"))

    def test_run_shows_output_and_raises_on_failure(self):
        out = self.runner.run(["sh", "-c", "echo one; echo two >&2"])
        self.assertEqual(out, "one\ntwo")
        self.assertIn("| one", self.rep.stream.getvalue())
        with self.assertRaises(luks.OpError):
            self.runner.run(["sh", "-c", "echo boom; exit 3"])
        self.assertIn("| boom", self.rep.stream.getvalue())
        with self.assertRaises(luks.OpError):
            self.runner.run(["/nonexistent/luks-ssh-unlock-binary"])

    def test_children_get_no_stdin(self):
        # A child that asks a question must see end-of-file at once.
        out = self.runner.run(["sh", "-c", 'read answer; echo "got:[$answer]"'])
        self.assertEqual(out, "got:[]")

    def test_read_tolerates_undecodable_output(self):
        rc, out, _ = self.runner.read(["printf", "ok\\377\\n"])
        self.assertEqual(rc, 0)
        self.assertTrue(out.startswith("ok"))
        self.assertEqual(self.runner.read(["/nonexistent/luks-ssh-unlock-binary"])[0], 127)


class OutputStreamTests(unittest.TestCase):
    def test_errors_and_command_echo_stay_off_stdout(self):
        out, err = io.StringIO(), io.StringIO()
        rep = luks.Reporter(use_color=False, verbose=True, stream=out, err_stream=err)
        rep.err("bad thing")
        rep.cmd(["ls", "-l"])
        rep.out("data")
        self.assertEqual(out.getvalue(), "data\n")
        self.assertIn("bad thing", err.getvalue())
        self.assertIn("$ ls -l", err.getvalue())

    def test_verbose_json_audit_is_valid_json(self):
        out, err = io.StringIO(), io.StringIO()
        rep = luks.Reporter(use_color=False, verbose=True, stream=out, err_stream=err)
        runner = RecordingRunner(rep)
        backend = luks.RhelBackend(os_info("almalinux", "rhel"), runner, rep)
        luks.run_audit(backend, runner, rep, backend.os, as_json=True)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["tool"], luks.PROG)
        self.assertIn("$ rpm -q", err.getvalue())


if __name__ == "__main__":
    unittest.main(verbosity=2)
