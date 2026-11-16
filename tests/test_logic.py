#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
Offline tests for luks_ssh_unlock.

They import the real module and drive its code through both distribution
families without installing anything, without root and without network:

  * OsInfo is built from simulated /etc/os-release contents;
  * backends get a recording Runner, whose reads return canned command output
    and whose writes and commands are captured instead of executed;
  * the code that really touches files (atomic writes, backups, rollback, the
    build-aside-and-swap of initramfs images) runs on real files in temporary
    directories, with only the external builder simulated;
  * image checks run on listings in the format the real tools print.

Covered: backend selection and the refusals before any change; the exact files
and commands each backend produces and their order; input validation; key
parsing; image verification; the rebuild, rollback and uninstall paths; the
audit's verdicts.

Not covered, and not coverable without a real target and a reboot: that dnf,
apt, dracut and update-initramfs build a working image, and that a machine
then boots and accepts the unlock. That needs a throwaway virtual machine.

Run:  python3 tests/test_logic.py
"""
import argparse
import glob
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import luks_ssh_unlock as luks  # noqa: E402

# Real public keys (their private halves were discarded right after creation).
ALICE = ("ssh-ed25519 "
         "AAAAC3NzaC1lZDI1NTE5AAAAIITy7lIMPtPGi6gyUE8evigaR1ms0pflUJbw9n4I9gzY "
         "alice@laptop")
BOB = ("ssh-ed25519 "
       "AAAAC3NzaC1lZDI1NTE5AAAAIMpEq6MqcMZgr/Ga5cDOyb57lxqzhSnaZEiWt+BUNUju "
       "bob@laptop")
CAROL = ("ecdsa-sha2-nistp256 "
         "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBCRcr+Ae9RwazX1t"
         "YMwOOsu2Qst2owglypFl0zcjDDM6+OtqzkrJZptjEPyh88aiVgQf7x5gxxzr5vKC9jZy"
         "I9A= carol@desk")
VALID_PUBKEY = ALICE


class RecordingRunner(luks.Runner):
    """A dry-run Runner that records writes/commands and returns canned reads."""

    def __init__(self, reporter, read_map=None):
        super().__init__(reporter, apply=False)
        self.read_map = read_map or {}
        self.writes = []   # (path, content, mode)
        self.runs = []     # argv list
        self.dirs = []     # path
        self.events = []   # ("run", command) / ("write", path) / ("remove", path)
        self.kept = []     # paths written with rollback=False
        self.removed = []  # paths passed to remove_file
        self.present = set()  # the files remove_file finds

    def read(self, argv):
        self.reporter.cmd(argv)  # echoed like the real Runner does
        key = " ".join(argv)
        for needle, result in self.read_map.items():
            if needle in key:
                return result
        return (127, "", "")  # default: command/file not found

    def run(self, argv, desc=None, env=None):
        self.runs.append(list(argv))
        self.events.append(("run", argv[0]))
        return ""

    def ensure_dir(self, path, mode=0o755, desc=None):
        self.dirs.append(path)
        return True

    def write_file(self, path, content, mode=0o644, desc=None, rollback=True):
        self.writes.append((path, content, mode))
        self.events.append(("write", path))
        if not rollback:
            self.kept.append(path)
        return True

    def remove_file(self, path, desc=None):
        self.removed.append(path)
        if path in self.present:
            self.events.append(("remove", path))
            return True
        return False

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


def stub_system(backend):
    """Make a backend independent of the machine the tests run on: no
    blockers, and for RHEL a known kernel with room to rebuild its image."""
    backend.blockers = lambda ip_param: []
    if isinstance(backend, luks.RhelBackend):
        backend.images = lambda: [("5.14.0-1.el9.x86_64",
                                   "/boot/initramfs-5.14.0-1.el9.x86_64.img")]
        backend.space_problems = lambda targets: []
    else:
        backend._grub_command = lambda: ["update-grub"]
    return backend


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

    def test_set_shell_var(self):
        new = 'OPTS="-p 2222"'
        # appended when there is no active assignment; a commented one stays
        self.assertEqual(luks.set_shell_var('#OPTS=""\nIFDOWN="*"\n', "OPTS", new),
                         '#OPTS=""\nIFDOWN="*"\n' + new + "\n")
        self.assertEqual(luks.set_shell_var("", "OPTS", new), new + "\n")
        self.assertEqual(luks.set_shell_var("A=1", "OPTS", new), "A=1\n" + new + "\n")
        # every active assignment is replaced (the last one would win)
        self.assertEqual(
            luks.set_shell_var('OPTS="-p 1"\nA=1\n  OPTS=x\n', "OPTS", new),
            new + "\nA=1\n" + new + "\n")
        # other variables with the same prefix are not touched
        self.assertEqual(luks.set_shell_var("OPTS_EXTRA=1\n", "OPTS", new),
                         "OPTS_EXTRA=1\n" + new + "\n")

    def test_port_arg(self):
        self.assertEqual(luks.port_arg("2222"), 2222)
        self.assertEqual(luks.port_arg("65535"), 65535)
        for bad in ("0", "70000", "-5", "abc", "22.5", ""):
            with self.assertRaises(argparse.ArgumentTypeError, msg=bad):
                luks.port_arg(bad)


class KeyParsingTests(unittest.TestCase):
    def test_every_key_is_kept(self):
        keys, errors = luks.parse_pubkeys("\n".join([ALICE, BOB, CAROL]) + "\n")
        self.assertEqual(keys, [ALICE, BOB, CAROL])
        self.assertEqual(errors, [])

    def test_duplicates_comments_and_bom_are_handled(self):
        same_key_other_comment = " ".join(ALICE.split()[:2]) + " alice@work"
        text = "﻿# team keys\n\n%s\n%s\n" % (ALICE, same_key_other_comment)
        keys, errors = luks.parse_pubkeys(text)
        self.assertEqual(keys, [ALICE])
        self.assertEqual(errors, [])

    def test_options_are_accepted_and_kept(self):
        line = 'command="cryptroot-unlock",no-port-forwarding ' + ALICE
        spaced = 'command="echo hello world" ' + BOB
        keys, errors = luks.parse_pubkeys(line + "\n" + spaced)
        self.assertEqual(keys, [line, spaced])
        self.assertEqual(errors, [])
        self.assertEqual(luks.key_ident(line), luks.key_ident(ALICE))
        self.assertEqual(luks.key_label(spaced), "bob@laptop")

    def test_dsa_is_rejected_with_a_reason(self):
        keys, errors = luks.parse_pubkeys("ssh-dss AAAAB3NzaC1kc3MAAACBAJ dsa@old")
        self.assertEqual(keys, [])
        self.assertEqual(len(errors), 1)
        self.assertIn("DSA", errors[0])

    def test_garbage_is_reported_never_skipped(self):
        wrong_type = "ssh-ed25519 " + CAROL.split()[1] + " mislabelled"
        for bad in ("not-a-key", "ssh-ed25519", "ssh-ed25519 !!!notbase64!!!",
                    "ssh-ed25519 AAAA", wrong_type):
            keys, errors = luks.parse_pubkeys(ALICE + "\n" + bad)
            self.assertEqual(keys, [ALICE], bad)
            self.assertEqual(len(errors), 1, bad)
            self.assertIn("line 2", errors[0])

    def test_key_forbids_pty(self):
        self.assertTrue(luks.key_forbids_pty("no-pty " + ALICE))
        self.assertTrue(luks.key_forbids_pty("restrict " + ALICE))
        self.assertFalse(luks.key_forbids_pty("restrict,pty " + ALICE))
        self.assertFalse(luks.key_forbids_pty('command="x no-pty y" ' + ALICE))
        self.assertFalse(luks.key_forbids_pty(ALICE))

    def test_collect_keys_merges_strings_and_files(self):
        tmp = tempfile.mkdtemp(prefix="luks-ssh-unlock-test-")
        self.addCleanup(shutil.rmtree, tmp, True)
        team = os.path.join(tmp, "team.pub")
        with open(team, "w") as fh:
            fh.write(BOB + "\n" + CAROL + "\n" + ALICE + "\n")
        keys, errors = luks.collect_keys([ALICE], [team])
        self.assertEqual(keys, [ALICE, BOB, CAROL])
        self.assertEqual(errors, [])

    def test_collect_keys_reports_bad_sources(self):
        tmp = tempfile.mkdtemp(prefix="luks-ssh-unlock-test-")
        self.addCleanup(shutil.rmtree, tmp, True)
        empty = os.path.join(tmp, "empty.pub")
        open(empty, "w").close()
        keys, errors = luks.collect_keys(["not-a-key"],
                                         [empty, os.path.join(tmp, "missing.pub")])
        self.assertEqual(keys, [])
        self.assertEqual(len(errors), 3)


class NetworkPlanTests(unittest.TestCase):
    def test_valid_plans(self):
        plan = luks.build_network_plan
        self.assertEqual(
            plan("10.0.0.50/24", "10.0.0.1", "eth0"),
            ("ip=10.0.0.50::10.0.0.1:255.255.255.0::eth0:none", []))
        self.assertEqual(plan("10.0.0.50/24", None, "ens3")[0],
                         "ip=10.0.0.50:::255.255.255.0::ens3:none")
        self.assertEqual(plan(dhcp=True), ("ip=dhcp", []))
        self.assertEqual(plan(interface="eth0", dhcp=True), ("ip=:::::eth0:dhcp", []))
        self.assertEqual(plan(), (None, []))

    def test_warnings(self):
        _, warnings = luks.build_network_plan("192.0.2.7/32", None, "eth0")
        self.assertEqual(len(warnings), 1)
        _, warnings = luks.build_network_plan("10.0.0.5/24", "192.168.9.1", "eth0")
        self.assertEqual(len(warnings), 1)
        # an on-link gateway for a /32 is the normal VPS setup: no warning
        self.assertEqual(
            luks.build_network_plan("192.0.2.7/32", "172.31.1.1", "eth0")[1], [])

    def test_wrong_values_are_rejected(self):
        cases = [
            dict(ip="10.0.0.50", interface="eth0"),                 # no prefix
            dict(ip="2001:db8::5/64", interface="eth0"),            # IPv6
            dict(ip="10.0.0.50/24"),                                # no interface
            dict(ip="10.0.0.0/24", interface="eth0"),               # network address
            dict(ip="10.0.0.255/24", interface="eth0"),             # broadcast address
            dict(ip="10.0.0.5/24", gateway="not-an-ip", interface="eth0"),
            dict(ip="10.0.0.5/24", gateway="10.0.0.l", interface="eth0"),
            dict(ip="10.0.0.5/24", gateway="10.0.0.5", interface="eth0"),
            dict(ip="10.0.0.5/24", interface="eth0", dhcp=True),    # both
            dict(dhcp=True, gateway="10.0.0.1"),                    # gateway + dhcp
            dict(gateway="10.0.0.1"),                               # nothing to apply to
            dict(interface="eth0"),
            dict(dhcp=True, interface="eth0 rd.break"),             # extra kernel arg
            dict(dhcp=True, interface="eth0:1"),
            dict(dhcp=True, interface="a-very-long-interface-name"),
            dict(dhcp=True, interface=""),
        ]
        for kw in cases:
            with self.assertRaises(ValueError, msg=str(kw)):
                luks.build_network_plan(**kw)

    def test_shell_code_cannot_reach_the_config(self):
        evil = 'eth0"; echo INJECTED >&2; "'
        for kw in (dict(dhcp=True, interface=evil),
                   dict(ip="10.0.0.5/24", gateway="10.0.0.1", interface=evil),
                   dict(ip="10.0.0.5/24", gateway='10.0.0.1"; id; "', interface="eth0"),
                   dict(ip="10.0.0.5/24", gateway="$(id)", interface="eth0"),
                   dict(dhcp=True, interface="`id`")):
            with self.assertRaises(ValueError, msg=str(kw)):
                luks.build_network_plan(**kw)


class RhelBackendTests(unittest.TestCase):
    def _backend(self, read_map=None):
        rep = make_reporter()
        runner = RecordingRunner(rep, read_map)
        backend = luks.RhelBackend(os_info("almalinux", "rhel"), runner, rep)
        stub_system(backend)
        return backend, runner

    def test_key_file_is_the_one_dracut_sshd_reads(self):
        b, runner = self._backend()
        # No /root/.ssh/dracut_authorized_keys: the /etc file is used.
        with mock.patch.object(luks, "path_state", return_value="missing"):
            self.assertEqual(b.authorized_keys_path(), "/etc/dracut-sshd/authorized_keys")
        # It exists: dracut-sshd would read it first, so it is the one managed.
        present = lambda p: "present" if p == b.ROOT_DEDICATED else "missing"  # noqa: E731
        with mock.patch.object(luks, "path_state", side_effect=present):
            self.assertEqual(b.authorized_keys_path(), b.ROOT_DEDICATED)
            b.write_authorized_keys([ALICE])
        self.assertEqual(list(runner.write_map()), [b.ROOT_DEDICATED])
        self.assertIn("in preference", runner.reporter.stream.getvalue())
        # Never root's main authorized_keys.
        self.assertNotEqual(b.authorized_keys_path(), b.ROOT_MAIN)

    def test_port_is_written_for_the_initramfs_sshd(self):
        b, runner = self._backend()
        with mock.patch.object(luks, "read_state", return_value=("missing", None)):
            b.configure_network(None, 2222)
        self.assertIn('SSHD_OPTS="-p 2222"', runner.write_map()[b.SYSCONFIG])

    def test_other_sysconfig_lines_survive(self):
        b, runner = self._backend()
        existing = 'FOO="bar"\nSSHD_OPTS="-p 99 -o LogLevel=DEBUG"\n'
        with mock.patch.object(luks, "read_state", return_value=("ok", existing)):
            b.configure_network(None, 2200)
            self.assertEqual(b.configured_port(), 99)
        self.assertEqual(runner.write_map()[b.SYSCONFIG],
                         'FOO="bar"\nSSHD_OPTS="-p 2200"\n')

    def test_dracut_conf_content(self):
        b, runner = self._backend()
        with mock.patch.object(luks, "read_state", return_value=("missing", None)):
            b.configure_network("ip=10.0.0.50::10.0.0.1:255.255.255.0::eth0:none", 2222)
        content = runner.write_map()[b.CONF]
        self.assertIn('add_dracutmodules+=" network "', content)
        self.assertIn('kernel_cmdline+=" rd.neednet=1 ip=10.0.0.50::10.0.0.1:'
                      '255.255.255.0::eth0:none "', content)
        # appended, never assigned: other snippets' kernel_cmdline survives
        self.assertNotIn('kernel_cmdline="', content)
        # no module is named that a later package removal could take away
        self.assertNotIn(" sshd \"", content)
        self.assertNotIn("network-manager", content)
        self.assertNotIn("systemd-networkd", content)
        # without ip= the network module is still added, the cmdline is not
        self.assertNotIn("kernel_cmdline", b.dracut_conf(None))
        self.assertIn('add_dracutmodules+=" network "', b.dracut_conf(None))

    @unittest.skipUnless(shutil.which("bash"), "needs bash")
    def test_dracut_conf_is_inert_without_the_sshd_module(self):
        b, _ = self._backend()
        tmp = tempfile.mkdtemp(prefix="luks-ssh-unlock-test-")
        self.addCleanup(shutil.rmtree, tmp, True)
        conf = os.path.join(tmp, "60-test.conf")
        with open(conf, "w") as fh:
            fh.write(b.dracut_conf("ip=dhcp") + "\n")
        script = ('dracutbasedir="$1"; add_dracutmodules=" lvm "; kernel_cmdline="quiet"; '
                  '. "$2"; printf "[%s][%s]" "$add_dracutmodules" "$kernel_cmdline"')

        def source():
            return subprocess.run(["bash", "-c", script, "bash", tmp, conf],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  universal_newlines=True)
        # dracut-sshd not installed: the file changes nothing
        result = source()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "[ lvm ][quiet]")
        # installed: the network module and the cmdline are appended
        os.makedirs(os.path.join(tmp, "modules.d", "46sshd"))
        result = source()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "[ lvm  network ][quiet rd.neednet=1 ip=dhcp ]")

    def test_fips_systems_get_an_ecdsa_host_key(self):
        b, runner = self._backend()
        with mock.patch.object(luks.glob, "glob", return_value=[]), \
                mock.patch.object(luks, "_read_text", return_value="1\n"):
            b.ensure_host_key()
        cmd = runner.flat_runs()[0]
        self.assertIn("-t ecdsa", cmd)
        self.assertIn("/etc/ssh/dracut_ssh_host_ecdsa_key", cmd)

    def test_existing_dedicated_host_key_is_kept(self):
        b, runner = self._backend()
        with mock.patch.object(luks.glob, "glob",
                               return_value=["/etc/ssh/dracut_ssh_host_rsa_key"]):
            self.assertTrue(b.uses_dedicated_host_key())
            b.ensure_host_key()
        self.assertEqual(runner.runs, [])

    def test_connect_hint_is_accurate(self):
        b, _ = self._backend()
        hint = b.connect_hint(2222)
        self.assertIn("ssh -p 2222", hint)
        self.assertIn("systemd-tty-ask-password-agent", hint)
        self.assertNotIn("changed", hint)
        self.assertIn("changed", b.connect_hint(22))

    def test_end_to_end_dryrun(self):
        read_map = {
            "rpm -q": (1, "", ""),              # dracut-sshd not installed
            "lsblk": (0, "crypto_LUKS\next4\n", ""),
        }
        b, runner = self._backend(read_map)
        rep = runner.reporter
        args = argparse.Namespace(
            apply=False, pubkey=VALID_PUBKEY, authorized_keys=None, port=2222,
            ip="10.0.0.50/24", gateway="10.0.0.1", interface="eth0",
            dhcp=False, force=False)
        with mock.patch.object(luks.os.path, "exists", return_value=False), \
                mock.patch.object(luks, "path_state", return_value="missing"):
            rc = luks.run_install(b, runner, rep, b.os, args)
        self.assertEqual(rc, 0)
        flat = runner.flat_runs()
        self.assertTrue(any(c.startswith("dnf -y install") for c in flat), flat)
        self.assertTrue(any("ssh-keygen" in c and "dracut_ssh_host_ed25519_key" in c
                            for c in flat), flat)
        # nothing is rebuilt in place, and never with --regenerate-all
        self.assertFalse(any("regenerate-all" in c for c in flat), flat)
        self.assertIn("build a new image for kernel 5.14.0-1.el9.x86_64",
                      rep.stream.getvalue())
        wpaths = set(runner.write_map())
        self.assertIn("/etc/dracut-sshd/authorized_keys", wpaths)
        self.assertIn("/etc/dracut.conf.d/60-luks-ssh-unlock.conf", wpaths)
        self.assertIn(VALID_PUBKEY,
                      runner.write_map()["/etc/dracut-sshd/authorized_keys"])


class DebianBackendTests(unittest.TestCase):
    def _backend(self, read_map=None):
        rep = make_reporter()
        runner = RecordingRunner(rep, read_map)
        backend = luks.DebianBackend(os_info("ubuntu", "debian", "24.04"), runner, rep)
        stub_system(backend)
        return backend, runner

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
        b, runner = self._backend()
        b._conf_dir = lambda: b.NEW_DIR
        b.configure_network("ip=10.0.0.50::10.0.0.1:255.255.255.0::eth0:none", 2222)
        wmap = runner.write_map()
        self.assertIn('DROPBEAR_OPTIONS="-I 600 -j -k -p 2222 -s"',
                      wmap["/etc/dropbear/initramfs/dropbear.conf"])
        self.assertIn('GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX '
                      'ip=10.0.0.50::10.0.0.1:255.255.255.0::eth0:none"',
                      wmap["/etc/default/grub.d/99-luks-ssh-unlock.cfg"])
        self.assertIn("update-grub", runner.flat_runs())

    def test_old_layout_uses_the_file_name_the_hook_reads(self):
        # Debian 11 / Ubuntu 20.04: /etc/dropbear-initramfs/config, not dropbear.conf
        b, runner = self._backend()
        b._conf_dir = lambda: b.OLD_DIR
        with mock.patch.object(luks, "read_state", return_value=("missing", None)):
            b.configure_network(None, 2222)
        self.assertEqual(list(runner.write_map()), ["/etc/dropbear-initramfs/config"])
        b._conf_dir = lambda: b.NEW_DIR
        self.assertEqual(b._conf_file(), "/etc/dropbear/initramfs/dropbear.conf")

    def test_other_dropbear_settings_survive(self):
        b, runner = self._backend()
        b._conf_dir = lambda: b.NEW_DIR
        shipped = ('#\n# Command line options to pass to dropbear(8)\n#\n'
                   '#DROPBEAR_OPTIONS=""\n\nIFDOWN="none"\n'
                   'DROPBEAR_SHUTDOWN_TIMEOUT=120\n')
        with mock.patch.object(luks, "read_state", return_value=("ok", shipped)):
            b.configure_network(None, 2200)
        content = runner.write_map()["/etc/dropbear/initramfs/dropbear.conf"]
        self.assertTrue(content.startswith(shipped))
        self.assertIn('IFDOWN="none"', content)
        self.assertEqual(content.count("DROPBEAR_OPTIONS="), 2)  # the comment + ours
        self.assertTrue(content.rstrip().endswith('DROPBEAR_OPTIONS="-I 600 -j -k -p 2200 -s"'))

    def test_changing_the_port_replaces_the_old_line(self):
        b, runner = self._backend()
        b._conf_dir = lambda: b.NEW_DIR
        current = 'IFDOWN="*"\nDROPBEAR_OPTIONS="-I 600 -j -k -p 2222 -s"\n'
        with mock.patch.object(luks, "read_state", return_value=("ok", current)):
            self.assertEqual(b.configured_port(), 2222)
            b.configure_network(None, 4022)
        self.assertEqual(runner.write_map()["/etc/dropbear/initramfs/dropbear.conf"],
                         'IFDOWN="*"\nDROPBEAR_OPTIONS="-I 600 -j -k -p 4022 -s"\n')

    def test_no_network_note_mentions_the_dhcp_default(self):
        b, _ = self._backend()
        self.assertIn("DHCP", b.no_network_note())
        rhel = luks.RhelBackend(os_info("almalinux", "rhel"), b.runner, b.reporter)
        self.assertIn("rd.neednet=1", rhel.no_network_note())

    def test_grub_command(self):
        b, _ = self._backend()
        find = luks.DebianBackend._grub_command  # the real method

        def world(files, tools):
            return (mock.patch.object(luks.os.path, "exists", side_effect=lambda p: p in files),
                    mock.patch.object(luks, "_which", side_effect=lambda n: n in tools))
        cases = [
            ({"/etc/default/grub"}, {"update-grub", "grub-mkconfig"}, ["update-grub"]),
            ({"/etc/default/grub", "/boot/grub/grub.cfg"}, {"grub-mkconfig"},
             ["grub-mkconfig", "-o", "/boot/grub/grub.cfg"]),
            ({"/etc/default/grub"}, {"grub-mkconfig"}, None),   # no grub.cfg to refresh
            (set(), {"update-grub"}, None),                     # systemd-boot, Raspberry Pi
            ({"/etc/default/grub"}, set(), None),
        ]
        for files, tools, expected in cases:
            exists, which = world(files, tools)
            with exists, which:
                self.assertEqual(find(b), expected, (files, tools))

    def test_end_to_end_dryrun(self):
        read_map = {
            "dpkg-query": (1, "", ""),          # packages not installed
            "lsblk": (0, "crypto_LUKS\n", ""),
        }
        b, runner = self._backend(read_map)
        b._conf_dir = lambda: b.NEW_DIR
        rep = runner.reporter
        args = argparse.Namespace(
            apply=False, pubkey=VALID_PUBKEY, authorized_keys=None, port=2222,
            ip="10.0.0.50/24", gateway="10.0.0.1", interface="eth0",
            dhcp=False, force=False)
        with mock.patch.object(luks.os.path, "exists", return_value=False), \
                mock.patch.object(luks, "path_state", return_value="missing"):
            rc = luks.run_install(b, runner, rep, b.os, args)
        self.assertEqual(rc, 0)
        flat = runner.flat_runs()
        # apt may install, never remove (no silent swap of the initramfs generator)
        self.assertIn("apt-get -y --no-remove install dropbear-initramfs "
                      "cryptsetup-initramfs", flat)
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
        stub_system(b)
        with mock.patch.object(luks.os.path, "exists", return_value=False), \
                mock.patch.object(luks, "path_state", return_value="missing"):
            return luks.run_install(b, runner, rep, b.os, args), runner

    def test_bare_ip_rejected(self):
        rc, runner = self._run(self._args(ip="10.0.0.50", interface="eth0"))
        self.assertEqual(rc, 1)
        self.assertEqual(runner.writes, [])

    def test_ipv6_rejected(self):
        rc, _ = self._run(self._args(ip="2001:db8::5/64", interface="eth0"))
        self.assertEqual(rc, 1)

    def test_bad_pubkey_rejected(self):
        rc, runner = self._run(self._args(pubkey="not-a-key", dhcp=True))
        self.assertEqual(rc, 1)
        self.assertEqual(runner.writes, [])

    def test_one_bad_key_among_good_ones_stops_the_install(self):
        rc, runner = self._run(self._args(pubkey=[ALICE, "ssh-dss AAAA old"], dhcp=True))
        self.assertEqual(rc, 1)
        self.assertEqual(runner.writes, [])

    def test_network_choice_is_required(self):
        rc, runner = self._run(self._args())
        self.assertEqual(rc, 1)
        self.assertEqual(runner.writes, [])

    def test_nonsense_network_values_are_rejected_before_any_write(self):
        for kw in (dict(ip="10.0.0.5/24", gateway="not-an-ip", interface="eth0"),
                   dict(dhcp=True, interface="eth0 rd.break"),
                   dict(ip="10.0.0.5/24", gateway="10.0.0.1"),
                   dict(dhcp=True, gateway="10.0.0.1")):
            rc, runner = self._run(self._args(**kw))
            self.assertEqual(rc, 1, kw)
            self.assertEqual(runner.writes, [], kw)

    def test_all_keys_are_installed(self):
        rc, runner = self._run(self._args(pubkey=[ALICE, BOB], dhcp=True))
        self.assertEqual(rc, 0)
        content = runner.write_map()["/etc/dracut-sshd/authorized_keys"]
        self.assertEqual(content.splitlines(), [ALICE, BOB])

    def test_dry_run_proceeds_without_luks(self):
        rc, _ = self._run(self._args(dhcp=True), read_map={"lsblk": (0, "ext4\n", "")})
        self.assertEqual(rc, 0)

    def test_apply_without_luks_needs_force(self):
        def run(force):
            rep = make_reporter()
            runner = RecordingRunner(rep, {"lsblk": (0, "ext4\n", "")})
            runner.apply = True  # the recording methods still execute nothing
            b = luks.RhelBackend(os_info("almalinux", "rhel"), runner, rep)
            stub_system(b)
            b.rebuild_and_verify = lambda: [("5.14.0-1.el9", "/boot/initramfs.img", [])]
            with mock.patch.object(luks, "is_root", return_value=True), \
                    mock.patch.object(luks.os.path, "exists", return_value=False), \
                    mock.patch.object(luks, "path_state", return_value="missing"), \
                    mock.patch.object(luks, "read_state", return_value=("missing", None)):
                return luks.run_install(b, runner, rep, b.os,
                                        self._args(dhcp=True, force=force)), runner
        rc, runner = run(force=False)
        self.assertEqual(rc, 1)
        self.assertEqual(runner.writes, [])
        rc, runner = run(force=True)
        self.assertEqual(rc, 0)
        self.assertTrue(runner.writes)

    def test_no_network_still_writes_the_ssh_settings(self):
        rep = make_reporter()
        runner = RecordingRunner(rep, {"lsblk": (0, "crypto_LUKS\n", "")})
        b = luks.DebianBackend(os_info("debian"), runner, rep)
        stub_system(b)
        b._conf_dir = lambda: b.NEW_DIR
        args = self._args(no_network=True, port=2200)
        with mock.patch.object(luks.os.path, "exists", return_value=False), \
                mock.patch.object(luks, "path_state", return_value="missing"):
            rc = luks.run_install(b, runner, rep, b.os, args)
        self.assertEqual(rc, 0)
        wmap = runner.write_map()
        self.assertIn("-p 2200", wmap["/etc/dropbear/initramfs/dropbear.conf"])
        self.assertNotIn(b.GRUB_DROPIN, wmap)

    def test_replaced_keys_are_named(self):
        tmp = tempfile.mkdtemp(prefix="luks-ssh-unlock-test-")
        self.addCleanup(shutil.rmtree, tmp, True)
        path = os.path.join(tmp, "authorized_keys")
        with open(path, "w") as fh:
            fh.write(ALICE + "\n" + BOB + "\n")
        rep = make_reporter()
        luks._report_replaced_keys(rep, path, [ALICE, CAROL])
        text = rep.stream.getvalue()
        self.assertIn("bob@laptop", text)
        self.assertNotIn("alice@laptop", text)
        rep = make_reporter()
        luks._report_replaced_keys(rep, path, [BOB, ALICE])
        self.assertEqual(rep.stream.getvalue(), "")


class ParserTests(unittest.TestCase):
    def _parse(self, *argv):
        with mock.patch.object(sys, "stderr", io.StringIO()):
            return luks.build_parser().parse_args(list(argv))

    def test_keys_are_repeatable(self):
        args = self._parse("install", "--pubkey", ALICE, "--pubkey", BOB,
                           "--authorized-keys", "a.pub", "--dhcp")
        self.assertEqual(args.pubkey, [ALICE, BOB])
        self.assertEqual(args.authorized_keys, ["a.pub"])

    def test_network_choice_is_required_and_exclusive(self):
        for argv in (["install", "--pubkey", ALICE],
                     ["install", "--pubkey", ALICE, "--dhcp", "--no-network"],
                     ["install", "--pubkey", ALICE, "--dhcp", "--ip", "10.0.0.5/24"]):
            with self.assertRaises(SystemExit, msg=argv):
                self._parse(*argv)
        self.assertTrue(self._parse("install", "--pubkey", ALICE, "--no-network").no_network)

    def test_port_is_validated(self):
        for bad in ("0", "70000", "-5", "ssh"):
            with self.assertRaises(SystemExit, msg=bad):
                self._parse("install", "--pubkey", ALICE, "--dhcp", "--port", bad)
        self.assertEqual(
            self._parse("install", "--pubkey", ALICE, "--dhcp", "--port", "22").port, 22)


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

    def test_remove_file(self):
        p = os.path.join(self.tmp, "60-luks-ssh-unlock.conf")
        self.assertFalse(self.runner.remove_file(p))       # nothing there
        self.runner.write_file(p, "a=1")
        dry = luks.Runner(make_reporter(), apply=False)
        self.assertTrue(dry.remove_file(p))                # reported, not done
        self.assertTrue(os.path.exists(p))
        self.assertTrue(self.runner.remove_file(p))
        self.assertFalse(os.path.exists(p))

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

    def test_help_documents_commands_and_exit_status(self):
        text = luks.build_parser().format_help()
        for word in ("audit", "install", "uninstall", "show", "exit status",
                     "2 a remote unlock would fail", "3 unsupported distribution"):
            self.assertIn(word, text)

    def test_show_reports_the_setup(self):
        rep = make_reporter()
        runner = RecordingRunner(rep, {"lsblk": (0, "crypto_LUKS\n", "")})
        b = stub_system(luks.RhelBackend(os_info("almalinux", "rhel"), runner, rep))
        b.missing_packages = lambda: []
        b.configured_cmdline = lambda: "ip=dhcp"
        b.configured_port = lambda: 2222
        b.default_kernel = lambda: "5.14.0-1.el9.x86_64"
        b.host_public_keys = lambda: [("initramfs host key", ALICE, None)]
        with mock.patch.object(luks, "path_state", return_value="missing"):
            self.assertEqual(luks.run_show(b, runner, rep, b.os), 0)
        text = rep.stream.getvalue()
        for expected in ("supported   : yes", "ip=dhcp", "ssh port    : 2222",
                         "initramfs-5.14.0-1.el9.x86_64.img  (boots by default)",
                         "SHA256:rXQzOcDqgcJZyV2+y5c+lbBA9kKHfDAA81myUOje7+Q (ssh-ed25519)"):
            self.assertIn(expected, text)

    def test_after_install_notes(self):
        rep = make_reporter()
        rhel = luks.RhelBackend(os_info("almalinux", "rhel"), RecordingRunner(rep), rep)
        deb = luks.DebianBackend(os_info("debian"), RecordingRunner(rep), rep)
        rhel.configured_cmdline = deb.configured_cmdline = lambda: None
        self.assertEqual(len(rhel.after_install_notes()), 1)
        self.assertIn("kept in /boot", rhel.after_install_notes()[0])
        self.assertEqual(deb.after_install_notes(), [])
        rhel.configured_cmdline = deb.configured_cmdline = lambda: "ip=dhcp"
        self.assertEqual(len(rhel.after_install_notes()), 2)
        self.assertIn("cloud-init", deb.after_install_notes()[0])


# The host key generated for these tests and the fingerprint ssh-keygen -lf
# printed for it (and for ALICE): sha256_fingerprint() must agree with OpenSSH.
HOST = ("ssh-ed25519 "
        "AAAAC3NzaC1lZDI1NTE5AAAAIJuB96iMd9KbPRUIcAKM1qZ02crTehPa+SbeNlHd4ZiL "
        "initramfs host key")
HOST_FINGERPRINT = "SHA256:+HROVYKbgvcZNz1mV/h2Z4oRSGOcuibGgXSGSJeFs4s"
ALICE_FINGERPRINT = "SHA256:rXQzOcDqgcJZyV2+y5c+lbBA9kKHfDAA81myUOje7+Q"
IP = "ip=10.0.0.50::10.0.0.1:255.255.255.0::eth0:none"

# The shape of real `lsinitrd` output (dracut 057, AlmaLinux 9.8), cut down.
RHEL_LISTING = """\
Image: /boot/initramfs-5.14.0-1.el9.x86_64.img: 34M
========================================================================
Version: dracut-057-120.git20260728.el9_8

Arguments:  -f

dracut modules:
bash
systemd
sshd
========================================================================
crw-r--r--   1 root     root       5,   1 Aug 14 00:41 dev/console
lrwxrwxrwx   1 root     root            7 Aug 14 00:41 bin -> usr/bin
drwxr-xr-x   2 root     root            0 Aug 14 00:41 etc/cmdline.d
-rw-r--r--   1 root     root           52 Aug 14 00:41 etc/cmdline.d/01-default.conf
-rw-------   1 root     root          411 Aug 14 00:41 etc/ssh/ssh_host_ed25519_key
-rw-r--r--   1 root     root          100 Aug 14 00:41 etc/ssh/ssh_host_ed25519_key.pub
-rw-r--r--   1 root     root           20 Aug 14 00:41 etc/sysconfig/dracut-sshd
-rw-r--r--   1 root     root           28 Jul  7  2022 etc/vconsole.conf
-rw-------   1 root     root           94 Aug 14 00:41 root/.ssh/authorized_keys
-rwxr-xr-x   1 root     root      3893928 Aug 14 00:41 usr/sbin/NetworkManager
-rwxr-xr-x   1 root     root       941808 Aug 14 00:41 usr/sbin/sshd
"""
RHEL_FILES = {
    "root/.ssh/authorized_keys": ALICE + "\n",
    "etc/ssh/ssh_host_ed25519_key.pub": HOST + "\n",
    "etc/cmdline.d/01-default.conf": " rd.neednet=1 " + IP + " \n",
    "etc/sysconfig/dracut-sshd": 'SSHD_OPTS="-p 2222"\n',
}

# `lsinitramfs -l` prints the same cpio listing format.
DEBIAN_LISTING = """\
drwxr-xr-x   7 root     root            0 Nov 15 12:00 .
lrwxrwxrwx   1 root     root            7 Nov 15 12:00 bin -> usr/bin
-rw-r--r--   1 root     root           63 Nov 15 11:59 etc/dropbear/dropbear.conf
-rw-------   1 root     root           83 Nov 14 09:00 etc/dropbear/dropbear_ed25519_host_key
drwx------   3 root     root            0 Nov 15 12:00 root-pqTCLKR5AB
-rw-r--r--   1 root     root           94 Nov 15 12:00 root-pqTCLKR5AB/.ssh/authorized_keys
-rwxr-xr-x   1 root     root        18744 Nov 15 12:00 usr/bin/cryptroot-unlock
-rwxr-xr-x   1 root     root       236000 Nov 15 12:00 usr/sbin/dropbear
"""


class ImageRunner(RecordingRunner):
    """Answers the image listing and "print one file" commands from memory."""

    def __init__(self, reporter, listing, files=None, rc=0, err=""):
        super().__init__(reporter)
        self.listing, self.files, self.rc, self.err = listing, files or {}, rc, err

    def read(self, argv):
        if argv[0] in ("lsinitrd", "lsinitramfs"):
            if "-f" in argv:
                return (0, self.files.get(argv[argv.index("-f") + 1], ""), "")
            if self.rc != 0:
                return (self.rc, "", self.err)
            # lsinitramfs prints bare names unless asked for the long listing
            if argv[0] == "lsinitramfs" and "-l" not in argv:
                return (0, "".join(line.split()[-1] + "\n"
                                   for line in self.listing.splitlines()), "")
            return (0, self.listing, "")
        return super().read(argv)


def without(listing, *needles):
    """The listing minus every line that mentions one of `needles`."""
    return "".join(line for line in listing.splitlines(True)
                   if not any(n in line for n in needles))


class ImageVerificationTests(unittest.TestCase):
    """verify_image(): the image is compared with the system by content."""

    IMAGE = "/boot/initramfs-5.14.0-1.el9.x86_64.img"

    def _rhel(self, listing=RHEL_LISTING, files=None, keys=ALICE, hostpubs=None,
              ip=IP, port=2222, **runner_kw):
        rep = make_reporter()
        runner = ImageRunner(rep, listing, dict(RHEL_FILES if files is None else files),
                             **runner_kw)
        b = luks.RhelBackend(os_info("almalinux", "rhel"), runner, rep)
        hostpubs = {"ed25519": HOST} if hostpubs is None else hostpubs
        b.authorized_keys_path = lambda: b.ETC_DEDICATED
        b.dedicated_host_keys = lambda: ["/etc/ssh/dracut_ssh_host_%s_key" % t
                                         for t in sorted(hostpubs)]
        b.configured_cmdline = lambda: ip
        b.configured_port = lambda: port
        system = {b.ETC_DEDICATED: keys + "\n"}
        for ktype, line in hostpubs.items():
            system["/etc/ssh/dracut_ssh_host_%s_key.pub" % ktype] = line + "\n"
        patcher = mock.patch.object(luks, "_read_text", side_effect=system.get)
        patcher.start()
        self.addCleanup(patcher.stop)
        return b

    def _debian(self, listing=DEBIAN_LISTING, sizes=None, mtimes=None):
        rep = make_reporter()
        b = luks.DebianBackend(os_info("debian"), ImageRunner(rep, listing), rep)
        b._conf_dir = lambda: b.NEW_DIR
        sizes = {"/etc/dropbear/initramfs/authorized_keys": 94,
                 "/etc/dropbear/initramfs/dropbear.conf": 63} if sizes is None else sizes
        mtimes = dict({self.IMAGE: 1000.0}, **(mtimes or {}))

        def lookup(table):
            def get(path):
                if path not in table:
                    raise FileNotFoundError(path)
                return table[path]
            return get
        for name, table in (("getsize", sizes), ("getmtime", mtimes)):
            patcher = mock.patch.object(luks.os.path, name, side_effect=lookup(table))
            patcher.start()
            self.addCleanup(patcher.stop)
        return b

    # -- helpers ----------------------------------------------------------- #
    def test_listing_parser_reads_the_real_format(self):
        names = luks.parse_cpio_listing(RHEL_LISTING)
        self.assertEqual(names["usr/sbin/sshd"], 941808)
        self.assertEqual(names["etc/vconsole.conf"], 28)      # "Jul  7  2022" date form
        self.assertEqual(names["dev/console"], 5)             # device: major, minor
        self.assertIn("bin", names)                           # symlink under its own name
        self.assertNotIn("bash", names)                       # header lines are not files
        self.assertEqual(len(names), 11)
        self.assertEqual(luks.parse_cpio_listing(
            "-rw-r--r--   1 root     root           12 Nov 15 12:00 ./conf/conf.d/x\n"),
            {"conf/conf.d/x": 12})

    def test_fingerprint_matches_ssh_keygen(self):
        self.assertEqual(luks.sha256_fingerprint(HOST), HOST_FINGERPRINT)
        self.assertEqual(luks.sha256_fingerprint(ALICE), ALICE_FINGERPRINT)
        self.assertEqual(luks.sha256_fingerprint('command="x" ' + ALICE), ALICE_FINGERPRINT)
        self.assertIsNone(luks.sha256_fingerprint("not a key"))
        self.assertIsNone(luks.sha256_fingerprint(""))

    # -- RHEL -------------------------------------------------------------- #
    def test_a_correct_image_has_no_problems(self):
        self.assertEqual(self._rhel().verify_image(self.IMAGE), [])

    def test_dedicated_host_key_is_recognised_under_its_standard_name(self):
        # dracut-sshd installs /etc/ssh/dracut_ssh_host_ed25519_key into the
        # image as etc/ssh/ssh_host_ed25519_key. Looking for "dracut_ssh_host_"
        # in the listing reported every correct image as broken.
        self.assertNotIn("dracut_ssh_host_", RHEL_LISTING)
        self.assertEqual(self._rhel().verify_image(self.IMAGE), [])

    def test_system_host_key_in_the_image_is_a_problem(self):
        files = dict(RHEL_FILES, **{"etc/ssh/ssh_host_ed25519_key.pub": BOB + "\n"})
        problems = self._rhel(files=files).verify_image(self.IMAGE)
        self.assertEqual(len(problems), 1)
        self.assertIn("not the dedicated one", problems[0])
        # a key type for which no dedicated key exists is the system's own
        listing = RHEL_LISTING + ("-rw-------   1 root     root         2602 Aug 14 00:41 "
                                  "etc/ssh/ssh_host_rsa_key\n")
        problems = self._rhel(listing=listing).verify_image(self.IMAGE)
        self.assertEqual(len(problems), 1)
        self.assertIn("system's own rsa host key", problems[0])
        # no dedicated key at all: everything inside is the system's
        problems = self._rhel(hostpubs={}).verify_image(self.IMAGE)
        self.assertTrue(any("system's own ed25519" in p for p in problems))

    def test_stale_or_foreign_keys_are_a_problem(self):
        # the key file gained a key after the image was built
        problems = self._rhel(keys=ALICE + "\n" + BOB).verify_image(self.IMAGE)
        self.assertEqual(len(problems), 1)
        self.assertIn("/etc/dracut-sshd/authorized_keys", problems[0])
        # same key, other comment and options: still the same key
        same = 'no-port-forwarding ' + " ".join(ALICE.split()[:2]) + " other-comment"
        self.assertEqual(self._rhel(keys=same).verify_image(self.IMAGE), [])

    def test_each_missing_piece_is_named(self):
        cases = [
            (without(RHEL_LISTING, "usr/sbin/sshd"), "sshd is not in the image"),
            (without(RHEL_LISTING, "authorized_keys"), "no authorized_keys"),
            (without(RHEL_LISTING, "ssh_host_"), "no SSH host key"),
            (without(RHEL_LISTING, "NetworkManager"), "no network stack"),
            (without(RHEL_LISTING, "01-default.conf"), "boot network settings"),
            (without(RHEL_LISTING, "sysconfig/dracut-sshd"), "port 2222 is not set"),
        ]
        for listing, expected in cases:
            problems = self._rhel(listing=listing).verify_image(self.IMAGE)
            self.assertTrue(any(expected in p for p in problems), (expected, problems))

    def test_settings_are_compared_by_value(self):
        files = dict(RHEL_FILES, **{"etc/cmdline.d/01-default.conf": " rd.neednet=1 ip=dhcp \n"})
        self.assertTrue(any("boot network settings" in p
                            for p in self._rhel(files=files).verify_image(self.IMAGE)))
        files = dict(RHEL_FILES, **{"etc/sysconfig/dracut-sshd": 'SSHD_OPTS="-p 22222"\n'})
        self.assertTrue(any("port 2222" in p
                            for p in self._rhel(files=files).verify_image(self.IMAGE)))
        # ip= not managed here (--no-network): the settings are not demanded
        listing = without(RHEL_LISTING, "01-default.conf")
        self.assertEqual(self._rhel(listing=listing, ip=None).verify_image(self.IMAGE), [])

    def test_usr_merged_sbin_is_accepted(self):
        listing = RHEL_LISTING.replace("usr/sbin/sshd", "usr/bin/sshd")
        self.assertEqual(self._rhel(listing=listing).verify_image(self.IMAGE), [])

    def test_unreadable_image_is_not_guessed_at(self):
        b = self._rhel(rc=1, err="lsinitrd: cannot open image: Permission denied")
        with self.assertRaises(luks.ImageUnreadable) as caught:
            b.verify_image(self.IMAGE)
        self.assertIn("run as root", str(caught.exception))
        with self.assertRaises(luks.ImageUnreadable):
            self._rhel(rc=127).verify_image(self.IMAGE)
        with self.assertRaises(luks.ImageUnreadable):
            self._rhel(listing="no entries here\n").verify_image(self.IMAGE)

    def test_every_kernel_is_checked(self):
        b = self._rhel()
        b.images = lambda: [("5.14.0-1.el9", "/boot/a.img"), ("5.14.0-2.el9", "/boot/b.img")]
        self.assertEqual(b.verify_images(),
                         [("5.14.0-1.el9", "/boot/a.img", []),
                          ("5.14.0-2.el9", "/boot/b.img", [])])

    # -- Debian ------------------------------------------------------------ #
    def test_debian_correct_image(self):
        self.assertEqual(self._debian().verify_image(self.IMAGE), [])

    def test_debian_missing_pieces(self):
        cases = [
            (without(DEBIAN_LISTING, "usr/sbin/dropbear"), "dropbear is not in the image"),
            (without(DEBIAN_LISTING, "cryptroot-unlock"), "cryptroot-unlock is not"),
            (without(DEBIAN_LISTING, "host_key"), "no dropbear host key"),
            (without(DEBIAN_LISTING, "authorized_keys"), "no authorized_keys"),
            (without(DEBIAN_LISTING, "dropbear.conf"), "dropbear options"),
        ]
        for listing, expected in cases:
            problems = self._debian(listing=listing).verify_image(self.IMAGE)
            self.assertTrue(any(expected in p for p in problems), (expected, problems))

    def test_debian_changed_configuration_is_detected(self):
        conf = "/etc/dropbear/initramfs/dropbear.conf"
        keys = "/etc/dropbear/initramfs/authorized_keys"
        # another key file than the one in the image (by size)
        problems = self._debian(sizes={keys: 188, conf: 63}).verify_image(self.IMAGE)
        self.assertEqual(len(problems), 1)
        self.assertIn("keys in the image", problems[0])
        # the options changed (another port)
        problems = self._debian(sizes={keys: 94, conf: 70}).verify_image(self.IMAGE)
        self.assertEqual(len(problems), 1)
        self.assertIn("dropbear options", problems[0])
        # same size, but written after the image was built
        problems = self._debian(mtimes={keys: 2000.0}).verify_image(self.IMAGE)
        self.assertEqual(problems, ["%s was changed after the image was built" % keys])

    def test_debian_hook_warning_fails_the_rebuild(self):
        rep = make_reporter()
        runner = RecordingRunner(rep)
        runner.run = lambda argv, desc=None, env=None: (
            "update-initramfs: Generating /boot/initrd.img-6.1.0-13-amd64\n"
            "dropbear: WARNING: Invalid authorized_keys file, SSH login to "
            "initramfs won't work!")
        b = luks.DebianBackend(os_info("debian"), runner, rep)
        with self.assertRaises(luks.OpError) as caught:
            b.rebuild_initramfs()
        self.assertIn("won't work", str(caught.exception))

    def test_debian_fingerprint_is_computed_not_copied(self):
        rep = make_reporter()
        runner = RecordingRunner(rep, {"dropbearkey": (
            0, "Public key portion is:\n%s\nFingerprint: md5 aa:bb:cc:dd\n" % HOST, "")})
        b = luks.DebianBackend(os_info("debian"), runner, rep)
        b._conf_dir = lambda: b.NEW_DIR
        present = lambda p: "present" if p.endswith("ed25519_host_key") else "missing"  # noqa: E731
        with mock.patch.object(luks, "path_state", side_effect=present):
            self.assertEqual(b.host_key_fingerprints(),
                             [("initramfs host key", HOST_FINGERPRINT + " (ssh-ed25519)")])


class VerificationOutcomeTests(unittest.TestCase):
    """What install and audit do with the result of the image check."""

    ARGS = dict(apply=True, pubkey=ALICE, authorized_keys=None, port=2222, ip=None,
                gateway=None, interface=None, dhcp=True, force=False)

    def _install(self, results):
        rep = make_reporter()
        runner = RecordingRunner(rep, {"lsblk": (0, "crypto_LUKS\n", "")})
        runner.apply = True
        b = luks.RhelBackend(os_info("almalinux", "rhel"), runner, rep)
        stub_system(b)
        b.rebuild_and_verify = lambda: results
        b.host_public_keys = lambda: [("initramfs host key", HOST, None)]
        with mock.patch.object(luks, "is_root", return_value=True), \
                mock.patch.object(luks, "path_state", return_value="missing"), \
                mock.patch.object(luks, "read_state", return_value=("missing", None)), \
                mock.patch.object(luks.glob, "glob", return_value=[]):
            rc = luks.run_install(b, runner, rep, b.os, argparse.Namespace(**self.ARGS))
        return rc, rep.stream.getvalue()

    def test_install_fails_when_an_image_fails_the_check(self):
        rc, text = self._install([("5.14.0-1.el9", "/boot/a.img", []),
                                  ("5.14.0-2.el9", "/boot/b.img", ["sshd is not in the image"])])
        self.assertEqual(rc, 1)
        self.assertIn("/boot/b.img: sshd is not in the image", text)
        self.assertIn("would not work", text)
        self.assertNotIn("Next steps", text)

    def test_install_fails_when_there_is_nothing_to_check(self):
        rc, _ = self._install([])
        self.assertEqual(rc, 1)

    def test_install_succeeds_and_prints_what_to_pin(self):
        rc, text = self._install([("5.14.0-1.el9", "/boot/a.img", [])])
        self.assertEqual(rc, 0)
        self.assertIn(HOST_FINGERPRINT, text)
        self.assertIn("[<server-ip>]:2222 ssh-ed25519 " + HOST.split()[1], text)
        self.assertIn("systemd-tty-ask-password-agent", text)

    def _audit(self, results=None, missing=(), default=None, error=None):
        rep = make_reporter()
        runner = RecordingRunner(rep)
        b = luks.RhelBackend(os_info("almalinux", "rhel"), runner, rep)
        stub_system(b)
        b.missing_packages = lambda: list(missing)
        b.default_kernel = lambda: default

        def verify():
            if error:
                raise error
            return results
        b.verify_images = verify
        rc = luks.run_audit(b, runner, rep, b.os)
        return rc, rep.stream.getvalue()

    def test_audit_flags_the_kernel_that_would_fail(self):
        rc, text = self._audit(
            [("5.14.0-1.el9", "/boot/a.img", []),
             ("5.14.0-2.el9", "/boot/b.img", ["no authorized_keys in the image"])],
            default="5.14.0-2.el9")
        self.assertEqual(rc, 2)
        self.assertIn("would fail with kernel 5.14.0-2.el9 (boots by default)", text)
        self.assertIn("no authorized_keys in the image", text)
        self.assertIn("complete unlock setup (1 image(s))", text)

    def test_audit_does_not_check_images_when_nothing_is_installed(self):
        rc, text = self._audit(error=AssertionError("must not be called"),
                               missing=["dracut-sshd"])
        self.assertIn("Remote unlock is not installed", text)
        self.assertNotEqual(rc, 2)

    def test_audit_says_when_it_cannot_read_the_images(self):
        _, text = self._audit(error=luks.ImageUnreadable("cannot read /boot/a.img: "
                                                          "permission denied (run as root)"))
        self.assertIn("Initramfs images not inspected", text)
        self.assertIn("run as root", text)
        self.assertNotIn("would fail", text)


class AuditTests(unittest.TestCase):
    """What the audit says about keys, network and port of an installed setup."""

    def _audit(self, backend_class=luks.RhelBackend, os_id="almalinux", files=None,
               mode=0o600, ip=IP, port=2222, installed=True):
        rep = make_reporter()
        runner = RecordingRunner(rep, {"lsblk": (0, "crypto_LUKS\n", "")})
        b = stub_system(backend_class(os_info(os_id), runner, rep))
        if backend_class is luks.DebianBackend:
            b._conf_dir = lambda: b.NEW_DIR
        b.missing_packages = lambda: [] if installed else b.required_packages()
        b.verify_images = lambda: [("5.14.0-1.el9", "/boot/initramfs.img", [])]
        b.uses_dedicated_host_key = lambda: True
        b.host_public_keys = lambda: [("initramfs host key", HOST, None)]
        b.configured_cmdline = lambda: ip
        b.configured_port = lambda: port
        files = files or {}
        with mock.patch.object(luks, "read_state",
                               side_effect=lambda p: files.get(p, ("missing", None))), \
                mock.patch.object(luks, "file_mode", return_value=mode):
            rc = luks.run_audit(b, runner, rep, b.os)
        return rc, rep.stream.getvalue(), b

    R = luks.RhelBackend

    def test_healthy_setup_is_clean(self):
        rc, text, _ = self._audit(files={self.R.ETC_DEDICATED: ("ok", ALICE + "\n" + BOB + "\n")})
        self.assertEqual(rc, 0, text)
        self.assertIn("Dedicated unlock keys present (2)", text)
        self.assertIn("alice@laptop, bob@laptop", text)
        self.assertIn(HOST_FINGERPRINT, text)
        self.assertIn("SSH port in the initramfs: 2222", text)

    def test_the_file_the_ssh_package_reads_first_is_the_one_reported(self):
        files = {self.R.ROOT_DEDICATED: ("ok", BOB + "\n"),
                 self.R.ETC_DEDICATED: ("ok", ALICE + "\n"),
                 self.R.ROOT_MAIN: ("ok", CAROL + "\n")}
        _, text, _ = self._audit(files=files)
        self.assertIn(self.R.ROOT_DEDICATED + ": bob@laptop", text)
        self.assertNotIn("alice@laptop", text)

    def test_roots_own_authorized_keys_is_flagged(self):
        rc, text, _ = self._audit(files={self.R.ROOT_MAIN: ("ok", ALICE + "\n")})
        self.assertEqual(rc, 2)
        self.assertIn("takes root's own authorized_keys", text)
        self.assertNotIn("Dedicated unlock keys present", text)

    def test_unreadable_is_unknown_not_missing(self):
        # without root /root/.ssh cannot be looked into: say so, do not guess
        rc, text, _ = self._audit(files={self.R.ROOT_DEDICATED: ("denied", None),
                                         self.R.ETC_DEDICATED: ("ok", ALICE + "\n")})
        self.assertIn("Unlock keys not inspected", text)
        self.assertNotIn("No unlock key configured", text)
        self.assertNotIn("Dedicated unlock keys present", text)
        self.assertEqual(rc, 0)

    def test_missing_and_broken_key_files(self):
        rc, text, _ = self._audit()
        self.assertEqual(rc, 1)
        self.assertIn("No unlock key configured", text)
        rc, text, _ = self._audit(files={self.R.ETC_DEDICATED: ("ok", "garbage\n")})
        self.assertEqual(rc, 2)
        self.assertIn("no valid key", text)

    def test_key_file_warnings(self):
        _, text, _ = self._audit(files={self.R.ETC_DEDICATED: ("ok", ALICE + "\nssh-dss AAAA x\n")})
        self.assertIn("1 unusable line(s)", text)
        self.assertIn("line 2", text)
        _, text, _ = self._audit(files={self.R.ETC_DEDICATED: ("ok", "no-pty " + ALICE + "\n")})
        self.assertIn("cannot be used to unlock", text)
        rc, text, _ = self._audit(files={self.R.ETC_DEDICATED: ("ok", ALICE + "\n")}, mode=0o644)
        self.assertEqual(rc, 1)
        self.assertIn("group/world accessible", text)

    def test_network_is_judged_by_whole_parameters(self):
        keys = {self.R.ETC_DEDICATED: ("ok", ALICE + "\n")}
        # "ip=" inside another parameter is not a network configuration
        cmdline = dict(keys, **{"/proc/cmdline": ("ok", "ro rd.iscsi.ip=10.0.0.9 quiet\n")})
        rc, text, _ = self._audit(files=cmdline, ip=None)
        self.assertEqual(rc, 1)
        self.assertIn("No boot-time network configuration", text)
        # a real ip= set by other means is reported as such
        cmdline = dict(keys, **{"/proc/cmdline": ("ok", "ro ip=dhcp rd.neednet=1\n")})
        rc, text, _ = self._audit(files=cmdline, ip=None)
        self.assertEqual(rc, 0)
        self.assertIn("ip=dhcp (not managed by this tool)", text)

    def test_debian_without_ip_uses_dhcp(self):
        keys = {"/etc/dropbear/initramfs/authorized_keys": ("ok", ALICE + "\n")}
        rc, text, _ = self._audit(luks.DebianBackend, "debian", files=keys, ip=None, port=None)
        self.assertEqual(rc, 0, text)
        self.assertIn("DHCP on every interface", text)
        self.assertIn("SSH port in the initramfs: 22 (none configured)", text)

    def test_debian_id_pub_files_count_as_keys(self):
        keys = {"/etc/dropbear/initramfs/id_ed25519.pub": ("ok", ALICE + "\n")}
        _, text, _ = self._audit(luks.DebianBackend, "debian", files=keys)
        self.assertIn("id_ed25519.pub: alice@laptop", text)

    def test_nothing_is_guessed_when_not_installed(self):
        rc, text, _ = self._audit(installed=False,
                                  files={self.R.ROOT_MAIN: ("ok", ALICE + "\n")})
        self.assertIn("Remote unlock is not installed", text)
        for finding in ("takes root's own", "unlock key", "Initramfs uses",
                        "network configuration", "SSH port", "would fail"):
            self.assertNotIn(finding, text)
        self.assertEqual(rc, 1)  # the missing packages, nothing worse


class InstallOrderAndRollbackTests(unittest.TestCase):
    """The order of the steps, and what a failed run leaves behind."""

    ARGS = dict(apply=False, pubkey=ALICE, authorized_keys=None, port=2222,
                ip="10.0.0.50/24", gateway="10.0.0.1", interface="eth0",
                dhcp=False, force=False)

    def _dry_install(self, backend_class, os_id):
        rep = make_reporter()
        runner = RecordingRunner(rep, {"lsblk": (0, "crypto_LUKS\n", ""),
                                       "rpm -q": (1, "", ""), "dpkg-query": (1, "", "")})
        b = stub_system(backend_class(os_info(os_id), runner, rep))
        if backend_class is luks.DebianBackend:
            b._conf_dir = lambda: b.NEW_DIR
        with mock.patch.object(luks, "path_state", return_value="missing"), \
                mock.patch.object(luks, "read_state", return_value=("missing", None)), \
                mock.patch.object(luks.glob, "glob", return_value=[]):
            rc = luks.run_install(b, runner, rep, b.os, argparse.Namespace(**self.ARGS))
        self.assertEqual(rc, 0, rep.stream.getvalue())
        return b, runner

    def test_rhel_puts_the_keys_in_place_before_the_package(self):
        # dracut-sshd includes itself in every image as soon as it is installed
        # and would take root's keys and the system's host keys if the
        # dedicated ones were not there yet.
        b, runner = self._dry_install(luks.RhelBackend, "almalinux")
        self.assertEqual(runner.events, [
            ("write", b.ETC_DEDICATED),
            ("run", "ssh-keygen"),
            ("run", "dnf"),
            ("write", b.SYSCONFIG),
            ("write", b.CONF),
        ])

    def test_debian_changes_the_kernel_command_line_last(self):
        b, runner = self._dry_install(luks.DebianBackend, "debian")
        self.assertEqual(runner.events, [
            ("run", "apt-get"),
            ("write", "/etc/dropbear/initramfs/authorized_keys"),
            ("write", "/etc/dropbear/initramfs/dropbear.conf"),
            ("run", "update-initramfs"),
            ("write", b.GRUB_DROPIN),
            ("run", "update-grub"),
        ])

    def test_debian_leaves_the_command_line_alone_when_the_images_are_bad(self):
        rep = make_reporter()
        runner = RecordingRunner(rep, {"dpkg-query": (0, "install ok installed", "")})
        b = stub_system(luks.DebianBackend(os_info("debian"), runner, rep))
        b._conf_dir = lambda: b.NEW_DIR
        b.rebuild_and_verify = lambda: [("6.1.0-13-amd64", "/boot/initrd.img-6.1.0-13-amd64",
                                         ["dropbear is not in the image"])]
        with mock.patch.object(luks, "read_state", return_value=("missing", None)):
            results = b.apply_install([ALICE], IP, 2222)
        self.assertTrue(results[0][2])
        self.assertNotIn(b.GRUB_DROPIN, runner.write_map())
        self.assertNotIn("update-grub", runner.flat_runs())

    def test_only_the_key_file_survives_a_rollback(self):
        for backend_class, os_id in ((luks.RhelBackend, "almalinux"),
                                     (luks.DebianBackend, "debian")):
            b, runner = self._dry_install(backend_class, os_id)
            self.assertEqual(runner.kept, [b.authorized_keys_path()], os_id)

    # -- the real Runner: what rollback() does to files -------------------- #
    def _tmp(self):
        tmp = tempfile.mkdtemp(prefix="luks-ssh-unlock-test-")
        self.addCleanup(shutil.rmtree, tmp, True)
        return tmp

    def test_rollback_restores_changed_files_and_removes_created_ones(self):
        tmp = self._tmp()
        existing = os.path.join(tmp, "existing.conf")
        created = os.path.join(tmp, "created.conf")
        keys = os.path.join(tmp, "authorized_keys")
        with open(existing, "w") as fh:
            fh.write("before\n")
        runner = luks.Runner(make_reporter(), apply=True)
        runner.write_file(existing, "after")
        runner.write_file(created, "new")
        runner.write_file(created, "new, second write")
        runner.write_file(keys, ALICE, mode=0o600, rollback=False)
        undone = runner.rollback()
        self.assertEqual(sorted(set(undone)), [created, existing])
        with open(existing) as fh:
            self.assertEqual(fh.read(), "before\n")
        self.assertFalse(os.path.exists(created))
        with open(keys) as fh:
            self.assertEqual(fh.read(), ALICE + "\n")
        # the backups were used up by the restore; nothing else is left over
        self.assertEqual(sorted(os.listdir(tmp)), ["authorized_keys", "existing.conf"])
        self.assertEqual(runner.rollback(), [])

    def _failing_install(self, error):
        tmp = self._tmp()
        conf = os.path.join(tmp, "60-luks-ssh-unlock.conf")
        keys = os.path.join(tmp, "authorized_keys")
        rep = make_reporter()
        runner = luks.Runner(rep, apply=True)
        b = stub_system(luks.RhelBackend(os_info("almalinux", "rhel"), runner, rep))

        def apply_install(key_lines, ip_param, port):
            runner.write_file(keys, "\n".join(key_lines), mode=0o600, rollback=False)
            runner.write_file(conf, "add_dracutmodules+=\" network \"")
            raise error
        b.apply_install = apply_install
        args = dict(self.ARGS, apply=True, ip=None, gateway=None, interface=None, dhcp=True)
        with mock.patch.object(luks, "is_root", return_value=True), \
                mock.patch.object(luks, "detect_luks", return_value=(True, "test")):
            rc = luks.run_install(b, runner, rep, b.os, argparse.Namespace(**args))
        return rc, rep.stream.getvalue(), conf, keys

    def test_failed_install_rolls_the_settings_back(self):
        rc, text, conf, keys = self._failing_install(
            luks.OpError("the new image for kernel 5.14 failed the check"))
        self.assertEqual(rc, 1)
        self.assertFalse(os.path.exists(conf))      # would influence later builds
        self.assertTrue(os.path.exists(keys))       # harmless, and protective
        self.assertIn("rolled back", text)
        self.assertIn("NOT set up", text)
        self.assertNotIn("Next steps", text)

    def test_a_full_disk_ends_in_a_message_not_a_traceback(self):
        rc, text, conf, _keys = self._failing_install(
            OSError(28, "No space left on device", "/etc/sysconfig/dracut-sshd"))
        self.assertEqual(rc, 1)
        self.assertIn("No space left on device", text)
        self.assertFalse(os.path.exists(conf))

    def test_interrupt_rolls_back_too(self):
        with self.assertRaises(KeyboardInterrupt):
            self._failing_install(KeyboardInterrupt())


class UninstallTests(unittest.TestCase):
    R = luks.RhelBackend
    D = luks.DebianBackend

    def _rhel(self, installed=True, present=()):
        rep = make_reporter()
        runner = RecordingRunner(rep, {"rpm -q": (0 if installed else 1, "", "")})
        runner.present = set(present)
        b = stub_system(luks.RhelBackend(os_info("almalinux", "rhel"), runner, rep))
        b.dedicated_host_keys = lambda: ["/etc/ssh/dracut_ssh_host_ed25519_key"]
        return b, runner

    def _debian(self, installed=True, present=()):
        rep = make_reporter()
        status = (0, "install ok installed", "") if installed else (1, "", "")
        runner = RecordingRunner(rep, {"dpkg-query": status})
        runner.present = set(present)
        b = stub_system(luks.DebianBackend(os_info("debian"), runner, rep))
        b._conf_dir = lambda: b.NEW_DIR
        return b, runner

    def test_rhel_removes_the_package_and_the_settings(self):
        b, runner = self._rhel(present={self.R.CONF, self.R.SYSCONFIG, self.R.ETC_DEDICATED})
        self.assertIsNone(b.apply_uninstall(purge_keys=False))  # the runner is a dry one
        self.assertEqual(runner.events, [("run", "dnf"), ("remove", self.R.CONF),
                                         ("remove", self.R.SYSCONFIG)])
        self.assertEqual(runner.flat_runs(), ["dnf -y remove dracut-sshd"])
        self.assertNotIn(self.R.ETC_DEDICATED, runner.removed)  # keys stay unless asked
        self.assertIn("is not kept", runner.reporter.stream.getvalue())

    def test_rhel_purge_keys_takes_the_dedicated_keys_and_nothing_else(self):
        b, runner = self._rhel()
        b.apply_uninstall(purge_keys=True)
        for path in (self.R.ETC_DEDICATED, self.R.ROOT_DEDICATED,
                     "/etc/ssh/dracut_ssh_host_ed25519_key",
                     "/etc/ssh/dracut_ssh_host_ed25519_key.pub"):
            self.assertIn(path, runner.removed)
        self.assertNotIn(self.R.ROOT_MAIN, runner.removed)
        self.assertFalse(any("/ssh_host_" in p and "dracut" not in p for p in runner.removed))

    def test_rhel_without_the_package_only_rebuilds(self):
        b, runner = self._rhel(installed=False)
        b.apply_uninstall(purge_keys=False)
        self.assertEqual(runner.runs, [])

    def test_debian_takes_ip_off_first_and_keeps_cryptsetup(self):
        b, runner = self._debian(present={self.D.GRUB_DROPIN})
        self.assertIsNone(b.apply_uninstall(purge_keys=False))
        self.assertEqual(runner.events, [("remove", self.D.GRUB_DROPIN), ("run", "update-grub"),
                                         ("run", "apt-get"), ("run", "update-initramfs")])
        self.assertIn("apt-get -y remove dropbear-initramfs", runner.flat_runs())
        # cryptsetup-initramfs asks for the passphrase at the console: it stays
        self.assertFalse(any("cryptsetup" in c for c in runner.flat_runs()))
        self.assertNotIn("/etc/dropbear/initramfs/authorized_keys", runner.removed)

    def test_debian_without_drop_in_leaves_grub_alone(self):
        b, runner = self._debian()
        b.apply_uninstall(purge_keys=True)
        self.assertNotIn("update-grub", runner.flat_runs())
        self.assertIn("/etc/dropbear/initramfs/authorized_keys", runner.removed)

    def test_clean_image_check(self):
        rep = make_reporter()
        rhel = luks.RhelBackend(os_info("almalinux", "rhel"), ImageRunner(rep, RHEL_LISTING), rep)
        self.assertEqual(rhel.verify_image_clean("/boot/i.img"),
                         ["sshd is still in the image", "authorized_keys is still in the image"])
        clean = without(RHEL_LISTING, "usr/sbin/sshd", "authorized_keys")
        rhel = luks.RhelBackend(os_info("almalinux", "rhel"), ImageRunner(rep, clean), rep)
        self.assertEqual(rhel.verify_image_clean("/boot/i.img"), [])
        deb = luks.DebianBackend(os_info("debian"), ImageRunner(rep, DEBIAN_LISTING), rep)
        self.assertEqual(deb.verify_image_clean("/boot/i"), ["dropbear is still in the image"])
        clean = without(DEBIAN_LISTING, "usr/sbin/dropbear")
        deb = luks.DebianBackend(os_info("debian"), ImageRunner(rep, clean), rep)
        self.assertEqual(deb.verify_image_clean("/boot/i"), [])

    def _run(self, outcome, root=True):
        b, runner = self._rhel()
        runner.apply = True

        def apply_uninstall(purge_keys):
            if isinstance(outcome, Exception):
                raise outcome
            return outcome
        b.apply_uninstall = apply_uninstall
        args = argparse.Namespace(apply=True, purge_keys=False, skip_space_check=False)
        with mock.patch.object(luks, "is_root", return_value=root):
            rc = luks.run_uninstall(b, runner, runner.reporter, b.os, args)
        return rc, runner.reporter.stream.getvalue()

    def test_run_uninstall_outcomes(self):
        rc, text = self._run([("5.14.0-1.el9", "/boot/a.img", [])])
        self.assertEqual(rc, 0)
        self.assertIn("Remote unlock is removed", text)
        rc, text = self._run([("5.14.0-1.el9", "/boot/a.img", ["sshd is still in the image"])])
        self.assertEqual(rc, 1)
        self.assertIn("/boot/a.img: sshd is still in the image", text)
        rc, text = self._run(luks.OpError("command failed (rc=1): remove dracut-sshd"))
        self.assertEqual(rc, 1)
        self.assertIn("did not complete", text)
        rc, text = self._run(OSError(30, "Read-only file system"))
        self.assertEqual(rc, 1)
        rc, text = self._run([], root=False)
        self.assertEqual(rc, 1)
        self.assertIn("root", text)

    def test_parser(self):
        args = luks.build_parser().parse_args(["uninstall", "--apply", "--purge-keys"])
        self.assertEqual((args.command, args.apply, args.purge_keys),
                         ("uninstall", True, True))
        args = luks.build_parser().parse_args(["uninstall"])
        self.assertFalse(args.apply)


class SafeRebuildTests(unittest.TestCase):
    """RHEL: new images are built aside, checked, and only then swapped in.
    Real files in a temporary "/boot"; only dracut itself is simulated."""

    def setUp(self):
        self.boot = tempfile.mkdtemp(prefix="luks-ssh-unlock-boot-")
        self.addCleanup(shutil.rmtree, self.boot, True)
        self.rep = make_reporter()
        self.runner = RecordingRunner(self.rep)
        self.runner.apply = True
        self.b = luks.RhelBackend(os_info("almalinux", "rhel"), self.runner, self.rep)
        self.b.TMPDIR = self.boot
        self.kernels = ["5.14.0-1.el9", "5.14.0-2.el9"]
        self.targets = []
        for kver in self.kernels:
            image = os.path.join(self.boot, "initramfs-%s.img" % kver)
            with open(image, "w") as fh:
                fh.write("old image of %s\n" % kver)
            self.targets.append((kver, image))
        self.b.images = lambda: list(self.targets)
        self.b.space_problems = lambda targets: []
        self.verdicts = {}      # kernel -> problems found in its new image
        self.fail_build = set()
        self.b.verify_image = lambda image: self.verdicts.get(self._kver(image), [])

        def dracut(argv, desc=None, env=None):
            # ["dracut", "--force", <new image>, <kernel version>]
            self.runner.runs.append(list(argv))
            new, kver = argv[2], argv[3]
            if kver in self.fail_build:
                with open(new, "w") as fh:
                    fh.write("half written")  # a failed build may leave a partial file
                raise luks.OpError("command failed (rc=1): dracut")
            with open(new, "w") as fh:
                fh.write("new image of %s\n" % kver)
            return ""
        self.runner.run = dracut

    @staticmethod
    def _kver(image):
        return os.path.basename(image)[len("initramfs-"):].split(".img")[0]

    @staticmethod
    def _read(path):
        with open(path) as fh:
            return fh.read()

    def _assert_untouched(self):
        for kver, image in self.targets:
            self.assertEqual(self._read(image), "old image of %s\n" % kver)
            self.assertFalse(os.path.exists(image + self.b.IMAGE_PREVIOUS))
        self.assertEqual(sorted(os.listdir(self.boot)),
                         sorted(os.path.basename(i) for _k, i in self.targets))

    def test_images_are_swapped_in_after_all_are_verified(self):
        inodes = {image: os.stat(image).st_ino for _k, image in self.targets}
        results = self.b.rebuild_and_verify()
        self.assertEqual(results, [(k, i, []) for k, i in self.targets])
        for kver, image in self.targets:
            self.assertEqual(self._read(image), "new image of %s\n" % kver)
            previous = image + self.b.IMAGE_PREVIOUS
            self.assertEqual(self._read(previous), "old image of %s\n" % kver)
            # kept by hard link: no copy, no extra space
            self.assertEqual(os.stat(previous).st_ino, inodes[image])
        self.assertEqual(glob.glob(os.path.join(self.boot, "*.new")), [])
        # dracut was never pointed at an existing image, nor told to do them all
        self.assertEqual(len(self.runner.runs), 2)
        for argv in self.runner.runs:
            self.assertTrue(argv[2].endswith(self.b.IMAGE_NEW), argv)
            self.assertNotIn("--regenerate-all", argv)

    def test_a_failed_check_leaves_every_image_untouched(self):
        # the second kernel's new image is bad: the first must not be swapped either
        self.verdicts[self.kernels[1]] = ["sshd is not in the image"]
        with self.assertRaises(luks.OpError) as caught:
            self.b.rebuild_and_verify()
        self.assertIn("was not installed", str(caught.exception))
        self.assertIn("sshd is not in the image", str(caught.exception))
        self._assert_untouched()

    def test_a_failed_build_leaves_every_image_untouched(self):
        self.fail_build.add(self.kernels[1])
        with self.assertRaises(luks.OpError):
            self.b.rebuild_and_verify()
        self._assert_untouched()

    def test_an_unreadable_new_image_is_not_installed(self):
        def unreadable(image):
            raise luks.ImageUnreadable("cannot read %s" % image)
        self.b.verify_image = unreadable
        with self.assertRaises(luks.OpError):
            self.b.rebuild_and_verify()
        self._assert_untouched()

    def test_too_little_space_stops_before_any_build(self):
        self.b.space_problems = lambda targets: ["/boot has 10 MiB free; about 100 MiB "
                                                 "are needed"]
        with self.assertRaises(luks.OpError) as caught:
            self.b.rebuild_and_verify()
        self.assertIn("--skip-space-check", str(caught.exception))
        self.assertEqual(self.runner.runs, [])
        self._assert_untouched()
        # a dry run refuses too: the user learns before --apply
        self.runner.apply = False
        with self.assertRaises(luks.OpError):
            self.b.rebuild_and_verify()
        # and it can be overridden on purpose
        self.runner.apply = True
        self.b.skip_space_check = True
        self.assertEqual(len(self.b.rebuild_and_verify()), 2)
        self.assertIn("space check skipped", self.rep.stream.getvalue())

    def test_dry_run_builds_nothing(self):
        self.runner.apply = False
        self.assertIsNone(self.b.rebuild_and_verify())
        self.assertEqual(self.runner.runs, [])
        self._assert_untouched()
        self.assertIn("verify", self.rep.stream.getvalue())

    def test_second_run_replaces_the_kept_image(self):
        self.b.rebuild_and_verify()
        self.b.rebuild_and_verify()
        for kver, image in self.targets:
            # one kept image per kernel, holding what was there before this run
            self.assertEqual(self._read(image + self.b.IMAGE_PREVIOUS),
                             "new image of %s\n" % kver)
        self.assertEqual(len(os.listdir(self.boot)), 4)

    def test_kept_images_of_removed_kernels_are_dropped(self):
        stale = os.path.join(self.boot, "initramfs-4.18.0-old.img" + self.b.IMAGE_PREVIOUS)
        unrelated = os.path.join(self.boot, "initramfs-4.18.0-old.img.bak")
        for path in (stale, unrelated):
            with open(path, "w") as fh:
                fh.write("x")
        self.b.rebuild_and_verify()
        self.assertFalse(os.path.exists(stale))
        self.assertTrue(os.path.exists(unrelated))  # not ours: left alone

    def test_uninstall_rebuild_keeps_no_previous_image(self):
        # after an install every kernel has a kept image holding the SSH setup
        self.b.rebuild_and_verify()
        kept = [image + self.b.IMAGE_PREVIOUS for _k, image in self.targets]
        self.assertTrue(all(os.path.exists(p) for p in kept))
        # the uninstall rebuild uses its own check and leaves none of them
        seen = []
        results = self.b.rebuild_and_verify(check=lambda image: seen.append(image) or [],
                                            keep_previous=False)
        self.assertEqual(len(results), 2)
        self.assertEqual(len(seen), 2)
        self.assertFalse(any(os.path.exists(p) for p in kept))
        self.assertEqual(sorted(os.listdir(self.boot)),
                         sorted(os.path.basename(i) for _k, i in self.targets))

    def test_space_estimate(self):
        b = luks.RhelBackend(os_info("almalinux", "rhel"), self.runner, self.rep)
        b.TMPDIR = self.boot  # same filesystem as the images
        # two tiny images: 2 x 32 MiB next to them + 64 MiB to build = 128 MiB
        with mock.patch.object(luks, "_free_bytes", return_value=1 << 40):
            self.assertEqual(b.space_problems(self.targets), [])
        with mock.patch.object(luks, "_free_bytes", return_value=100 << 20):
            problems = b.space_problems(self.targets)
        self.assertEqual(len(problems), 1)
        self.assertIn("one filesystem", problems[0])
        self.assertIn("100 MiB free", problems[0])

        # /boot and the staging directory on different filesystems
        other = tempfile.mkdtemp(prefix="luks-ssh-unlock-tmp-")
        self.addCleanup(shutil.rmtree, other, True)
        b.TMPDIR = other
        real_stat = os.stat

        class Device(object):
            def __init__(self, dev):
                self.st_dev = dev

        def stat(path, *args, **kwargs):
            if path == self.boot:
                return Device(1)
            if path == other:
                return Device(2)
            return real_stat(path, *args, **kwargs)
        free = {self.boot: 100 << 20, other: 10 << 20}
        with mock.patch.object(luks.os, "stat", side_effect=stat), \
                mock.patch.object(luks, "_free_bytes", side_effect=free.get):
            problems = b.space_problems(self.targets)
        self.assertEqual(len(problems), 1)       # /boot is fine, the staging area is not
        self.assertIn(other, problems[0])


class PreflightTests(unittest.TestCase):
    """blockers(): what makes the tool refuse before it changes anything."""

    IMAGES = [("5.14.0-1.el9.x86_64", "/boot/initramfs-5.14.0-1.el9.x86_64.img")]

    def _rhel(self):
        rep = make_reporter()
        runner = RecordingRunner(rep)
        b = luks.RhelBackend(os_info("almalinux", "rhel"), runner, rep)
        b.images = lambda: list(self.IMAGES)
        b.initrd_network_handler = lambda: "network-manager"
        return b, runner

    @staticmethod
    def _rhel_blockers(b, ip_param=None, files=(), missing_tools=()):
        def which(name):
            return None if name in missing_tools else "/usr/bin/" + name
        with mock.patch.object(luks.os.path, "exists", side_effect=lambda p: p in files), \
                mock.patch.object(luks, "_which", side_effect=which):
            return b.blockers(ip_param)

    def _debian(self, installed):
        rep = make_reporter()
        runner = RecordingRunner(rep)
        b = luks.DebianBackend(os_info("ubuntu", "debian", "26.04"), runner, rep)
        b.package_installed = lambda name: name in installed
        return b, runner

    def test_healthy_rhel_system_has_no_blockers(self):
        b, _ = self._rhel()
        self.assertEqual(self._rhel_blockers(b, "ip=dhcp"), [])

    def test_ostree_systems_are_refused(self):
        b, _ = self._rhel()
        out = self._rhel_blockers(b, files={"/run/ostree-booted"})
        self.assertEqual(len(out), 1)
        self.assertIn("ostree", out[0])

    def test_missing_tools_and_images_are_reported(self):
        b, _ = self._rhel()
        out = self._rhel_blockers(b, missing_tools={"lsinitrd"})
        self.assertEqual(len(out), 1)
        self.assertIn("lsinitrd", out[0])
        b.images = lambda: []
        self.assertTrue(any("initramfs-<kernel>.img" in m for m in self._rhel_blockers(b)))

    def test_networkd_initrd_cannot_take_ip_from_cmdline_d(self):
        b, _ = self._rhel()
        b.initrd_network_handler = lambda: "systemd-networkd"
        out = self._rhel_blockers(b, "ip=dhcp")
        self.assertEqual(len(out), 1)
        self.assertIn("grubby", out[0])
        self.assertIn("--no-network", out[0])
        # leaving ip= alone is fine whatever handles the network
        self.assertEqual(self._rhel_blockers(b, None), [])

    def test_initrd_network_handler_follows_dracut(self):
        b, _ = self._rhel()
        handler = luks.RhelBackend.initrd_network_handler  # the real method
        nm = "/usr/libexec/nm-initrd-generator"
        networkd = "/usr/lib/systemd/systemd-networkd"
        cases = [
            (set(), {nm, networkd}, "network-manager"),
            (set(), {networkd}, "systemd-networkd"),
            (set(), set(), "network-legacy"),
            ({"/usr/lib/systemd/system/wicked.service"}, {nm}, "network-wicked"),
            ({"/usr/lib/systemd/system/connman.service"}, set(), "connman"),
        ]
        for files, executables, expected in cases:
            with mock.patch.object(luks.os.path, "exists",
                                   side_effect=lambda p, f=files: p in f), \
                    mock.patch.object(luks.os, "access",
                                      side_effect=lambda p, mode, e=executables: p in e):
                self.assertEqual(handler(b), expected)

    def test_epel_detection(self):
        b, _ = self._rhel()
        tmp = tempfile.mkdtemp(prefix="luks-ssh-unlock-test-")
        self.addCleanup(shutil.rmtree, tmp, True)

        def repo(name, text):
            path = os.path.join(tmp, name)
            with open(path, "w") as fh:
                fh.write(text)
            return path
        base = repo("base.repo", "[baseos]\nname=BaseOS\nenabled=1\n")
        epel_off = repo("epel-off.repo", "[epel]\nname=EPEL\nenabled=0\n")
        epel_on = repo("epel.repo", "[epel]\nname=EPEL\nenabled=1\n"
                                    "[epel-debuginfo]\nenabled=0\n")
        oracle = repo("oracle.repo", "[ol9_developer_EPEL]\nname=OL EPEL\n")
        with mock.patch.object(luks.glob, "glob", return_value=[base, epel_off]):
            self.assertFalse(b._epel_enabled())
            self.assertIn("EPEL", b.package_hint())
        for enabled in (epel_on, oracle):
            with mock.patch.object(luks.glob, "glob", return_value=[base, enabled]):
                self.assertTrue(b._epel_enabled(), enabled)
                self.assertEqual(b.package_hint(), "")
        fedora = luks.RhelBackend(os_info("fedora"), b.runner, b.reporter)
        with mock.patch.object(luks.glob, "glob", return_value=[base]):
            self.assertEqual(fedora.package_hint(), "")

    def test_failed_package_install_explains_epel(self):
        b, runner = self._rhel()

        def fail(argv, desc=None, env=None):
            raise luks.OpError("command failed (rc=1): install dracut-sshd")
        runner.run = fail
        with mock.patch.object(luks.glob, "glob", return_value=[]):
            with self.assertRaises(luks.OpError) as caught:
                b.install_packages(["dracut-sshd"])
        self.assertIn("EPEL", str(caught.exception))

    def test_dracut_based_debian_is_refused(self):
        b, _ = self._debian({"dracut", "dracut-core"})
        with mock.patch.object(luks, "_which", return_value="/usr/sbin/tool"):
            out = b.blockers(None)
        self.assertEqual(len(out), 1)
        self.assertIn("dracut", out[0])
        self.assertIn("replace the initramfs generator", out[0])

    def test_non_grub_debian_cannot_get_ip(self):
        b, _ = self._debian({"initramfs-tools"})
        b._grub_command = lambda: None
        with mock.patch.object(luks, "_which", return_value="/usr/sbin/tool"):
            out = b.blockers("ip=dhcp")
            self.assertEqual(len(out), 1)
            self.assertIn("--no-network", out[0])
            self.assertEqual(b.blockers(None), [])
            b._grub_command = lambda: ["update-grub"]
            self.assertEqual(b.blockers("ip=dhcp"), [])

    def test_install_stops_before_any_change(self):
        b, runner = self._debian({"dracut"})
        args = argparse.Namespace(
            apply=False, pubkey=ALICE, authorized_keys=None, port=2222, ip=None,
            gateway=None, interface=None, dhcp=True, force=False)
        with mock.patch.object(luks, "_which", return_value="/usr/sbin/tool"):
            rc = luks.run_install(b, runner, runner.reporter, b.os, args)
        self.assertEqual(rc, 1)
        self.assertEqual(runner.writes, [])
        self.assertEqual(runner.runs, [])
        self.assertIn("nothing was changed", runner.reporter.stream.getvalue())

    def test_audit_reports_blockers_as_high(self):
        b, runner = self._debian({"dracut"})
        with mock.patch.object(luks, "_which", return_value="/usr/sbin/tool"):
            rc = luks.run_audit(b, runner, runner.reporter, b.os)
        self.assertEqual(rc, 2)
        text = runner.reporter.stream.getvalue()
        self.assertIn("cannot be configured", text)
        # and it does not send the user to "install", which would be refused
        self.assertIn("not supported", text)
        self.assertNotIn("run: luks-ssh-unlock install\n", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
