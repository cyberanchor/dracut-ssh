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
        backend.blockers = lambda ip_param: []  # this machine is not the target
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
        backend = luks.DebianBackend(os_info("ubuntu", "debian", "24.04"), runner, rep)
        backend.blockers = lambda ip_param: []  # this machine is not the target
        backend._grub_command = lambda: ["update-grub"]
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
        b.blockers = lambda ip_param: []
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
            b.blockers = lambda ip_param: []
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
        b.blockers = lambda ip_param: []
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
