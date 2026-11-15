#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
luks-ssh-unlock - audit and configure remote LUKS unlocking over SSH in the
initramfs, on RHEL-family and Debian-family Linux systems.

This is ordinary headless-server administration. When a machine with an
encrypted root (or other boot-critical) volume reboots, someone must type the
LUKS passphrase before the system can continue. This tool puts a minimal SSH
server into the initramfs so an operator can connect over the network and enter
that passphrase, instead of needing physical console access.

It uses each distribution's *native* mechanism rather than forcing one tool
everywhere (forcing dracut onto Ubuntu is exactly what broke earlier kits):

    RHEL family (RHEL, AlmaLinux, Rocky, CentOS Stream, Fedora, Oracle Linux):
        dracut + dracut-sshd            -> OpenSSH server inside the initramfs
    Debian family (Debian, Ubuntu, Mint, Pop!_OS, ...):
        initramfs-tools + dropbear-initramfs + cryptsetup-initramfs

Design principles
-----------------
* `audit` is strictly read-only.
* `install` is a dry-run by default; nothing is changed without `--apply`.
* Every edited file is backed up first, and every change is idempotent.
* A dedicated unlock key is used (never /root/.ssh/authorized_keys, which would
  also grant root SSH to the running system).
* A dedicated initramfs host key is used where the backend allows it, so the
  system's private host keys are not copied into the unencrypted /boot.
* Host-key verification is never disabled. The tool prints the initramfs host
  key fingerprint so the operator can pin it.
* Checks on the generated image are done by parsing command output in Python,
  never `echo "$x" | grep -q` (which reports false misses under `set -o
  pipefail`).

No OS tests
-----------
This script was written without being run against a live install. Run `audit`
first, then `install` (dry-run) to review the plan, and validate in a VM or on
a snapshot before using it on a machine you cannot reach at the console.

Requires Python 3.6+ (standard library only).
"""

import argparse
import base64
import binascii
import datetime
import glob
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
from enum import IntEnum

if sys.version_info < (3, 6):
    sys.stderr.write("luks-ssh-unlock requires Python 3.6 or newer\n")
    sys.exit(1)

PROG = "luks-ssh-unlock"
VERSION = "1.0.0"
DEFAULT_PORT = 2222
# Marks the temporary and side files this tool creates next to managed files.
MARK = "luks-ssh-unlock"

# RHEL-family and Debian-family distribution IDs (from /etc/os-release ID / ID_LIKE)
RHEL_IDS = {
    "rhel", "redhat", "centos", "almalinux", "rocky", "fedora",
    "ol", "oracle", "scientific", "cloudlinux",
}
DEB_IDS = {
    "debian", "ubuntu", "linuxmint", "pop", "elementary", "neon",
    "devuan", "raspbian", "kali", "zorin",
}


# --------------------------------------------------------------------------- #
# Severity / findings
# --------------------------------------------------------------------------- #
class Severity(IntEnum):
    OK = 0
    INFO = 1
    WARN = 2
    HIGH = 3
    CRIT = 4


SEV_LABEL = {
    Severity.OK: "OK",
    Severity.INFO: "INFO",
    Severity.WARN: "WARN",
    Severity.HIGH: "HIGH",
    Severity.CRIT: "CRIT",
}


class Finding(object):
    __slots__ = ("check", "severity", "title", "detail", "fix")

    def __init__(self, check, severity, title, detail="", fix=""):
        self.check = check
        self.severity = severity
        self.title = title
        self.detail = detail
        self.fix = fix

    def as_dict(self):
        return {
            "check": self.check,
            "severity": SEV_LABEL[self.severity].lower(),
            "title": self.title,
            "detail": self.detail,
            "fix": self.fix,
        }


# --------------------------------------------------------------------------- #
# Terminal output
# --------------------------------------------------------------------------- #
class Reporter(object):
    _CODES = {
        "reset": "\033[0m", "bold": "\033[1m", "dim": "\033[2m",
        "red": "\033[31m", "green": "\033[32m", "yellow": "\033[33m",
        "blue": "\033[34m", "cyan": "\033[36m", "grey": "\033[90m",
    }
    _SEV_COLOR = {
        Severity.OK: "green", Severity.INFO: "cyan", Severity.WARN: "yellow",
        Severity.HIGH: "red", Severity.CRIT: "red",
    }

    def __init__(self, use_color=True, verbose=False, stream=None, err_stream=None):
        self.stream = stream or sys.stdout
        # Errors and the verbose command echo go to a separate stream, so that
        # machine-readable output on stdout stays clean. When only `stream` is
        # given (tests, embedding) everything goes there.
        self.err_stream = err_stream or (stream if stream is not None else sys.stderr)
        self.verbose = verbose
        allowed = bool(use_color) and os.environ.get("NO_COLOR") is None
        self.color = allowed and _isatty(self.stream)
        self.err_color = allowed and _isatty(self.err_stream)

    def _paint(self, enabled, text, *names):
        if not enabled:
            return text
        pre = "".join(self._CODES[n] for n in names)
        return pre + text + self._CODES["reset"]

    def _c(self, text, *names):
        return self._paint(self.color, text, *names)

    def out(self, text=""):
        # Flushed line by line: child processes write to the same terminal.
        self.stream.write(text + "\n")
        self.stream.flush()

    def _err_out(self, text):
        self.err_stream.write(text + "\n")
        self.err_stream.flush()

    def section(self, title):
        self.out("")
        self.out(self._c(title, "bold"))
        self.out(self._c("-" * len(title), "dim"))

    def step(self, text):
        self.out(self._c("==> ", "blue", "bold") + text)

    def ok(self, text):
        self.out(self._c("  ok  ", "green") + text)

    def warn(self, text):
        self.out(self._c(" warn ", "yellow") + text)

    def err(self, text):
        self._err_out(self._paint(self.err_color, " fail ", "red") + text)

    def dry(self, text):
        self.out(self._c("[dry-run] ", "cyan") + "would " + text)

    def cmd(self, argv):
        if self.verbose:
            self._err_out(self._paint(self.err_color, "  $ " + " ".join(argv), "grey"))

    def child(self, line):
        """One line of output from a command this tool is running."""
        self.out(self._c("      | ", "dim") + line)

    def finding(self, f):
        tag = self._c(" %-4s " % SEV_LABEL[f.severity], self._SEV_COLOR[f.severity])
        self.out("%s %s" % (tag, f.title))
        if f.detail:
            for line in f.detail.splitlines():
                self.out("        " + line)
        if f.fix:
            self.out("        " + self._c("fix: ", "dim") + f.fix)


# --------------------------------------------------------------------------- #
# Command / file operations (dry-run aware)
# --------------------------------------------------------------------------- #
class OpError(Exception):
    pass


class Runner(object):
    """Runs read operations always; gates mutating operations behind `apply`."""

    def __init__(self, reporter, apply=False):
        self.reporter = reporter
        self.apply = apply

    # -- reads: always executed -------------------------------------------- #
    def read(self, argv):
        """Run a read-only command. Returns (rc, stdout, stderr); rc=127 if the
        binary is missing, rc=126 on permission error."""
        self.reporter.cmd(argv)
        env = dict(os.environ)
        env["LC_ALL"] = "C"  # stable, parseable output
        try:
            p = subprocess.run(
                argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, env=env,
            )
        except FileNotFoundError:
            return 127, "", "command not found: %s" % argv[0]
        except PermissionError as exc:
            return 126, "", str(exc)
        return p.returncode, _decode(p.stdout), _decode(p.stderr)

    # -- mutations: gated by apply ----------------------------------------- #
    def run(self, argv, desc=None, env=None):
        """Run a command that changes the system. Its output is shown line by
        line as it arrives (package managers and initramfs builders print
        warnings that matter even when they exit 0) and is returned as text.
        Raises OpError when the command cannot be started or exits non-zero.
        In a dry run nothing is executed and "" is returned."""
        label = desc or " ".join(argv)
        if not self.apply:
            self.reporter.dry("run: " + label)
            return ""
        self.reporter.cmd(argv)
        runenv = dict(os.environ)
        if env:
            runenv.update(env)
        try:
            # stdin is closed: a child that asks a question must fail at once
            # rather than wait for an answer nobody can see.
            p = subprocess.Popen(
                argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, env=runenv,
            )
        except FileNotFoundError:
            raise OpError("command not found: %s" % argv[0])
        except PermissionError as exc:
            raise OpError("cannot run %s: %s" % (argv[0], exc))
        lines = []
        for raw in p.stdout:
            line = _decode(raw).rstrip("\r\n")
            lines.append(line)
            self.reporter.child(line)
        p.stdout.close()
        rc = p.wait()
        if rc != 0:
            raise OpError("command failed (rc=%d): %s" % (rc, label))
        self.reporter.ok(label)
        return "\n".join(lines)

    def ensure_dir(self, path, mode=0o755, desc=None):
        """Create `path` if it is missing. An existing directory is left as it
        is: its mode was chosen by a package or by the administrator."""
        if os.path.isdir(path):
            return True
        if not self.apply:
            self.reporter.dry("create directory %s (mode %s)" % (path, oct(mode)))
            return True
        os.makedirs(path, mode=mode, exist_ok=True)
        os.chmod(path, mode)
        self.reporter.ok("created %s" % (desc or path))
        return True

    def write_file(self, path, content, mode=0o644, desc=None):
        """Write `content` to `path` atomically, with mode `mode`.

        Returns True when the file was (or, in a dry run, would be) changed
        and False when it is already current: an unchanged file is neither
        rewritten nor backed up, so repeated runs leave no trail. A file that
        does change is backed up first, and if the backup cannot be made the
        original is left untouched (OpError)."""
        if not content.endswith("\n"):
            content += "\n"
        data = content.encode("utf-8")
        state, existing = read_state(path)
        current = state == "ok" and existing == content and file_mode(path) == mode
        if not self.apply:
            if current:
                self.reporter.dry("leave %s unchanged (already current)" % path)
            else:
                verb = "create" if state == "missing" else "update"
                self.reporter.dry("%s %s (%d bytes, mode %s)"
                                  % (verb, path, len(data), oct(mode)))
            return not current
        if current:
            self.reporter.ok("%s is already up to date" % (desc or path))
            return False
        parent = os.path.dirname(path) or "."
        if not os.path.isdir(parent):
            os.makedirs(parent, mode=0o755, exist_ok=True)
        backup = _backup_file(path)
        tmp = "%s.%s.tmp" % (path, MARK)
        try:
            if os.path.lexists(tmp):
                os.unlink(tmp)
            # Created with its final mode, so a private file is never
            # readable by others, not even for a moment.
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, mode)  # the umask may have cleared bits
            os.replace(tmp, path)
        except OSError:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        _fsync_dir(parent)
        msg = "wrote %s" % (desc or path)
        if backup:
            msg += " (backup: %s)" % backup
        self.reporter.ok(msg)
        return True


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #
def _isatty(stream):
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError):
        return False


def _decode(data):
    """Bytes from a child process as text; undecodable bytes never raise."""
    if isinstance(data, bytes):
        return data.decode("utf-8", "replace")
    return data or ""


def read_state(path):
    """Read a text file. Returns (state, text): state is "ok", "missing" (no
    such file) or "denied" (it is there, or may be, but cannot be read).
    Callers that must not confuse "absent" with "not allowed to look" use the
    state; the others use _read_text()."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return "ok", fh.read()
    except (FileNotFoundError, NotADirectoryError):
        return "missing", None
    except OSError:
        return "denied", None


def _read_text(path):
    return read_state(path)[1]


def _which(name):
    """Find a command, also in the sbin directories that an unprivileged
    user's PATH often lacks."""
    path = os.environ.get("PATH", "/usr/bin:/bin")
    return shutil.which(name, path=path + os.pathsep + "/usr/local/sbin:/usr/sbin:/sbin")


def path_state(path):
    """ "present", "missing" or "denied" (no permission to find out)."""
    try:
        os.stat(path)
        return "present"
    except (FileNotFoundError, NotADirectoryError):
        return "missing"
    except OSError:
        return "denied"


def set_shell_var(text, name, line):
    """Return shell-style config `text` with the assignment of `name` set to
    `line`. Every active (uncommented) assignment of the variable is replaced,
    since the last one would win when the file is sourced; if there is none,
    `line` is appended. Everything else in the file is kept as it is."""
    pattern = re.compile(r"^[ \t]*%s=.*$" % re.escape(name), re.M)
    if pattern.search(text):
        return pattern.sub(lambda _m: line, text)
    if text and not text.endswith("\n"):
        text += "\n"
    return text + line + "\n"


def _fsync_dir(path):
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _backup_file(path):
    """Copy `path` to a timestamped sibling, keeping its mode and times.
    Returns the backup path, or None when there is nothing to back up. Raises
    OpError when the copy fails: the caller must then not touch `path`."""
    if not os.path.lexists(path):
        return None
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    backup = "%s.bak-%s" % (path, stamp)
    serial = 1
    while os.path.lexists(backup):
        backup = "%s.bak-%s-%d" % (path, stamp, serial)
        serial += 1
    try:
        shutil.copy2(path, backup)
    except OSError as exc:
        try:
            os.unlink(backup)
        except OSError:
            pass
        raise OpError("cannot back up %s (%s); the file was left untouched"
                      % (path, exc))
    return backup


def parse_os_release(path="/etc/os-release"):
    data = {}
    text = _read_text(path) or ""
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        val = val.strip().strip('"').strip("'")
        data[key.strip()] = val
    return data


def cidr_to_netmask(prefix):
    net = ipaddress.ip_network("0.0.0.0/%d" % int(prefix), strict=False)
    return str(net.netmask)


def build_ip_cmdline(iface_addr, gateway, interface, dhcp):
    """Build the kernel `ip=` parameter.

    Format: ip=<client>:<server>:<gw>:<netmask>:<hostname>:<device>:<autoconf>
    (identical for dracut and initramfs-tools).
    """
    if dhcp:
        if interface:
            return "ip=:::::%s:dhcp" % interface
        return "ip=dhcp"
    client = str(iface_addr.ip)
    netmask = str(iface_addr.network.netmask)
    fields = [client, "", gateway or "", netmask, "", interface or "", "none"]
    return "ip=" + ":".join(fields)


_IFACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,14}$")
_SAFE_IP_PARAM = re.compile(r"^ip=[A-Za-z0-9.:_@-]+$")


def port_arg(text):
    """argparse type: a TCP port number."""
    try:
        port = int(text, 10)
    except ValueError:
        raise argparse.ArgumentTypeError("%r is not a port number" % text)
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be between 1 and 65535")
    return port


def build_network_plan(ip=None, gateway=None, interface=None, dhcp=False):
    """Validate the network options and return (ip_param, warnings).

    ip_param is the kernel `ip=` parameter, or None when no option was given
    (the caller then leaves boot networking alone). Raises ValueError, with a
    message meant for the user, for any value that is wrong. This is also
    what keeps the result safe to write into files that a shell sources as
    root (dracut.conf.d, grub.d): nothing but address characters gets
    through. A typo caught here would otherwise only show after a reboot, as
    a machine that cannot be reached."""
    warnings = []
    if interface is not None and not _IFACE_RE.match(interface):
        raise ValueError("--interface %r is not a usable interface name (letters, "
                         "digits and . _ @ - only, at most 15 characters)" % interface)
    if dhcp:
        if ip:
            raise ValueError("--ip and --dhcp are mutually exclusive")
        if gateway:
            raise ValueError("--gateway belongs to a static --ip, not to --dhcp")
        param = build_ip_cmdline(None, None, interface, True)
    elif ip:
        text = str(ip)
        if "/" not in text:
            raise ValueError("--ip needs a prefix length, e.g. 10.0.0.5/24 "
                             "(pass /32 explicitly for a point-to-point host route)")
        try:
            addr = ipaddress.ip_interface(text)
        except ValueError as exc:
            raise ValueError("invalid --ip %r: %s (use address/prefix, e.g. "
                             "10.0.0.5/24)" % (ip, exc))
        if addr.version != 4:
            raise ValueError("only IPv4 static addresses are supported in this "
                             "version (IPv6 needs a different ip= syntax); use "
                             "--dhcp otherwise")
        if not interface:
            raise ValueError("--ip needs --interface: without it the address goes "
                             "to whichever network card comes up first")
        net = addr.network
        if net.prefixlen < 31:
            if addr.ip == net.network_address:
                raise ValueError("--ip %s is the network address of %s, not a "
                                 "host address" % (addr.ip, net))
            if addr.ip == net.broadcast_address:
                raise ValueError("--ip %s is the broadcast address of %s, not a "
                                 "host address" % (addr.ip, net))
        gw = None
        if gateway:
            try:
                gw = ipaddress.IPv4Address(str(gateway))
            except ValueError:
                raise ValueError("--gateway %r is not an IPv4 address" % gateway)
            if gw == addr.ip:
                raise ValueError("--gateway must differ from the --ip address")
            if gw not in net and net.prefixlen != 32:
                warnings.append("gateway %s is outside %s; it has to be reachable "
                                "on the link" % (gw, net))
        elif net.prefixlen == 32:
            warnings.append("host route (/32) without --gateway may be unreachable")
        param = build_ip_cmdline(addr, str(gw) if gw else None, interface, False)
    else:
        if gateway or interface:
            raise ValueError("--gateway and --interface need --ip or --dhcp")
        return None, warnings
    if not _SAFE_IP_PARAM.match(param):
        raise ValueError("refusing to write the network parameter %r" % param)
    return param, warnings


# Key types that both OpenSSH and Dropbear accept for public-key login.
KEY_TYPES = (
    "ssh-ed25519", "ssh-rsa",
    "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
)
REJECTED_KEY_TYPES = {
    "ssh-dss": "DSA keys are no longer accepted by OpenSSH or Dropbear",
}


def _split_key_options(line):
    """Split an authorized_keys line into (options, rest). `options` is ""
    when the line starts with the key type; otherwise it is the leading
    option list, which may contain quoted spaces (command="...")."""
    fields = line.split(None, 1)
    if not fields:
        return "", ""
    if fields[0] in KEY_TYPES or fields[0] in REJECTED_KEY_TYPES:
        return "", line
    in_quotes = False
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == "\\" and in_quotes and i + 1 < len(line):
            i += 2
            continue
        if ch == '"':
            in_quotes = not in_quotes
        elif ch in " \t" and not in_quotes:
            break
        i += 1
    return line[:i], line[i:].strip()


def _blob_matches_type(blob, ktype):
    """True when `blob` is base64 and encodes a key of type `ktype`."""
    try:
        data = base64.b64decode(blob.encode("ascii"), validate=True)
    except (binascii.Error, ValueError):
        return False
    if len(data) < 4:
        return False
    length = int.from_bytes(data[:4], "big")
    return data[4:4 + length] == ktype.encode("ascii")


def key_ident(line):
    """(type, base64 blob) of one authorized_keys line, or None. Two lines
    with the same ident are the same key, whatever their options or comment."""
    _, rest = _split_key_options(line.strip())
    parts = rest.split()
    if len(parts) < 2 or parts[0] not in KEY_TYPES:
        return None
    return parts[0], parts[1]


def key_label(line):
    """The comment of a key line, or its type when it has none."""
    _, rest = _split_key_options(line.strip())
    parts = rest.split(None, 2)
    if len(parts) > 2:
        return parts[2]
    return parts[0] if parts else "?"


def key_forbids_pty(line):
    """True when the key's options would deny a terminal, which the unlock
    prompt needs."""
    options, _ = _split_key_options(line.strip())
    names = set(re.findall(r'(?:^|,)([A-Za-z0-9-]+)(?==|,|$)', options))
    if "no-pty" in names:
        return True
    return "restrict" in names and "pty" not in names


def parse_pubkeys(text):
    """Parse authorized_keys-style text. Returns (keys, errors): the valid key
    lines in order with duplicates removed, and one message per rejected
    line. Blank lines and # comments are skipped; a UTF-8 byte order mark is
    ignored. Lines may carry options (command="...", no-port-forwarding)."""
    keys, errors, seen = [], [], set()
    for number, raw in enumerate(text.lstrip("﻿").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        _, rest = _split_key_options(line)
        parts = rest.split()
        ktype = parts[0] if parts else ""
        if ktype in REJECTED_KEY_TYPES:
            errors.append("line %d: %s (%s)" % (number, REJECTED_KEY_TYPES[ktype], ktype))
            continue
        if len(parts) < 2 or ktype not in KEY_TYPES:
            errors.append("line %d: not an SSH public key" % number)
            continue
        if not _blob_matches_type(parts[1], ktype):
            errors.append("line %d: the key data is damaged or is not a %s key"
                          % (number, ktype))
            continue
        ident = (ktype, parts[1])
        if ident in seen:
            continue
        seen.add(ident)
        keys.append(line)
    return keys, errors


def collect_keys(strings, files):
    """Gather keys from --pubkey strings and --authorized-keys files.
    Returns (keys, errors); every invalid line is an error, so that no key is
    ever dropped silently."""
    keys, errors, seen = [], [], set()
    sources = [("--pubkey", s) for s in strings]
    for path in files:
        state, text = read_state(path)
        if state != "ok":
            errors.append("%s: cannot read the file (%s)" % (path, state))
            continue
        sources.append((path, text))
    for origin, text in sources:
        found, bad = parse_pubkeys(text)
        errors.extend("%s: %s" % (origin, msg) for msg in bad)
        if not found and not bad:
            errors.append("%s: no SSH public key found" % origin)
        for line in found:
            ident = key_ident(line)
            if ident not in seen:
                seen.add(ident)
                keys.append(line)
    return keys, errors


def file_mode(path):
    try:
        return os.stat(path).st_mode & 0o777
    except OSError:
        return None


# --------------------------------------------------------------------------- #
# OS detection
# --------------------------------------------------------------------------- #
class OsInfo(object):
    def __init__(self, osr):
        self.id = (osr.get("ID") or "").lower()
        self.id_like = (osr.get("ID_LIKE") or "").lower().split()
        self.version_id = osr.get("VERSION_ID") or ""
        self.pretty = osr.get("PRETTY_NAME") or self.id or "unknown"
        self.family = self._family()

    def _family(self):
        ids = {self.id} | set(self.id_like)
        if ids & RHEL_IDS:
            return "rhel"
        if ids & DEB_IDS:
            return "debian"
        return "unknown"


# --------------------------------------------------------------------------- #
# Backends
# --------------------------------------------------------------------------- #
_PORT_22_NOTE = (
    "\nNote: port 22 is also the port of the system's own sshd, which has a "
    "different host key,\nso your SSH client will report that the key changed. "
    "Another port avoids that.")


class Backend(object):
    family = ""
    pretty = ""

    def __init__(self, os_info, runner, reporter):
        self.os = os_info
        self.runner = runner
        self.reporter = reporter

    # -- can this system be handled at all? (reads) ------------------------- #
    def blockers(self, ip_param):
        """Reasons why this system cannot be configured, found before any
        change is made. `ip_param` is the planned ip= parameter, or None when
        boot networking is not managed here."""
        return []

    def images(self):
        """[(kernel version, image path)] for every bootable initramfs."""
        raise NotImplementedError

    def package_hint(self):
        """Extra advice for when the required packages cannot be installed."""
        return ""

    # -- packages (reads) -------------------------------------------------- #
    def required_packages(self):
        raise NotImplementedError

    def package_installed(self, name):
        raise NotImplementedError

    def missing_packages(self):
        return [p for p in self.required_packages() if not self.package_installed(p)]

    def install_packages(self, packages):
        raise NotImplementedError

    # -- key material ------------------------------------------------------ #
    def authorized_keys_path(self):
        raise NotImplementedError

    def write_authorized_keys(self, keys):
        """Write the dedicated key file so that it holds exactly `keys`."""
        raise NotImplementedError

    def ensure_host_key(self):
        """Ensure a dedicated initramfs host key exists. Returns a note str."""
        raise NotImplementedError

    def host_key_fingerprints(self):
        """Return list of (label, fingerprint-or-status)."""
        raise NotImplementedError

    def uses_dedicated_host_key(self):
        raise NotImplementedError

    # -- network / cmdline ------------------------------------------------- #
    def configure_network(self, ip_param, port):
        raise NotImplementedError

    def configured_cmdline(self):
        """Return the ip= string already configured by us, or None (read)."""
        raise NotImplementedError

    # -- initramfs --------------------------------------------------------- #
    def rebuild_initramfs(self):
        raise NotImplementedError

    def initramfs_path(self):
        raise NotImplementedError

    def inspect_initramfs(self):
        """Return (ok, entries) where entries is a list of matched paths, or
        (None, reason) if the image could not be read."""
        raise NotImplementedError

    # -- post-install hint ------------------------------------------------- #
    def connect_hint(self, port):
        raise NotImplementedError


class RhelBackend(Backend):
    family = "rhel"
    pretty = "dracut + dracut-sshd (OpenSSH in initramfs)"

    # dracut-sshd takes the first of these that exists (module-setup.sh):
    ROOT_DEDICATED = "/root/.ssh/dracut_authorized_keys"
    ETC_DEDICATED = "/etc/dracut-sshd/authorized_keys"
    ROOT_MAIN = "/root/.ssh/authorized_keys"
    AUTH_KEYS = ETC_DEDICATED
    # ... and these host keys instead of the system's, when any exists:
    HOST_KEY_GLOB = "/etc/ssh/dracut_ssh_host_*_key"
    CONF = "/etc/dracut.conf.d/60-luks-ssh-unlock.conf"
    # Read by the sshd unit inside the initramfs (EnvironmentFile).
    SYSCONFIG = "/etc/sysconfig/dracut-sshd"

    def _pkg_mgr(self):
        for mgr in ("dnf", "yum"):
            rc, _, _ = self.runner.read([mgr, "--version"])
            if rc == 0:
                return mgr
        return "dnf"

    def required_packages(self):
        return ["dracut-sshd"]

    def package_installed(self, name):
        rc, _, _ = self.runner.read(["rpm", "-q", name])
        return rc == 0

    def install_packages(self, packages):
        mgr = self._pkg_mgr()
        try:
            return self.runner.run([mgr, "-y", "install"] + packages,
                                   desc="install %s" % ", ".join(packages))
        except OpError as exc:
            raise OpError(str(exc) + self.package_hint())

    def _epel_enabled(self):
        """True when an enabled repository with "epel" in its id is configured."""
        for path in glob.glob("/etc/yum.repos.d/*.repo"):
            section, enabled = None, {}
            for raw in (_read_text(path) or "").splitlines():
                line = raw.strip()
                m = re.match(r"^\[(.+)\]$", line)
                if m:
                    section = m.group(1).lower()
                    enabled.setdefault(section, True)
                    continue
                m = re.match(r"^enabled\s*=\s*(\S+)", line)
                if m and section:
                    enabled[section] = m.group(1).lower() not in ("0", "false", "no")
            if any(on and "epel" in name for name, on in enabled.items()):
                return True
        return False

    def package_hint(self):
        if self.os.id == "fedora" or self._epel_enabled():
            return ""
        return ("\ndracut-sshd is in EPEL, which does not look enabled here. Enable "
                "it first (AlmaLinux, Rocky, CentOS Stream: dnf install epel-release; "
                "RHEL and Oracle Linux: https://docs.fedoraproject.org/en-US/epel/) "
                "and run again.")

    def images(self):
        out = []
        for dep in sorted(glob.glob("/lib/modules/*/modules.dep")):
            kver = os.path.basename(os.path.dirname(dep))
            image = "/boot/initramfs-%s.img" % kver
            if os.path.exists(image):
                out.append((kver, image))
        return out

    def initrd_network_handler(self):
        """The network stack that dracut's "network" module selects here; the
        same tests, in the same order, as modules.d/40network."""
        def unit(name):
            return any(os.path.exists(os.path.join(d, name))
                       for d in ("/usr/lib/systemd/system", "/lib/systemd/system"))
        if unit("wicked.service"):
            return "network-wicked"
        if unit("connman.service"):
            return "connman"
        if any(os.access(p, os.X_OK) for p in ("/usr/libexec/nm-initrd-generator",
                                               "/usr/lib/nm-initrd-generator")):
            return "network-manager"
        if any(os.access(p, os.X_OK) for p in ("/usr/lib/systemd/systemd-networkd",
                                               "/lib/systemd/systemd-networkd")):
            return "systemd-networkd"
        return "network-legacy"

    def blockers(self, ip_param):
        out = []
        if os.path.exists("/run/ostree-booted"):
            out.append("this is an image-based (ostree/bootc) system; its initramfs "
                       "is not built from /etc/dracut.conf.d on the host")
        for tool in ("dracut", "lsinitrd", "ssh-keygen"):
            if not _which(tool):
                out.append("required command not found: %s" % tool)
        if not self.images():
            out.append("no /boot/initramfs-<kernel>.img found: unsupported boot "
                       "layout (for example unified kernel images)")
        if ip_param is not None:
            # ip= is delivered through /etc/cmdline.d inside the image. dracut's
            # NetworkManager and legacy network code read that; systemd's own
            # network generator only reads the real kernel command line.
            handler = self.initrd_network_handler()
            if handler not in ("network-manager", "network-legacy"):
                out.append("the initramfs network is handled by %s here, which only "
                           "reads ip= from the real kernel command line. Set it there "
                           "(grubby --update-kernel=ALL --args='rd.neednet=1 %s') and "
                           "run install with --no-network" % (handler, ip_param))
        return out

    def authorized_keys_path(self):
        """The dedicated key file that dracut-sshd will really read. It
        prefers /root/.ssh/dracut_authorized_keys, so when that file exists
        it is the one to manage: keys written to /etc/dracut-sshd would be
        ignored without any message."""
        if path_state(self.ROOT_DEDICATED) == "present":
            return self.ROOT_DEDICATED
        return self.ETC_DEDICATED

    def write_authorized_keys(self, keys):
        path = self.authorized_keys_path()
        if path == self.ROOT_DEDICATED:
            self.reporter.warn("%s exists and dracut-sshd reads it in preference "
                               "to %s, so the keys go there"
                               % (self.ROOT_DEDICATED, self.ETC_DEDICATED))
        else:
            if path_state(self.ROOT_DEDICATED) == "denied":
                self.reporter.warn("cannot look into /root/.ssh without root; if %s "
                                   "exists it takes precedence" % self.ROOT_DEDICATED)
            self.runner.ensure_dir(os.path.dirname(path), mode=0o755)
        return self.runner.write_file(path, "\n".join(keys), mode=0o600,
                                      desc="dedicated unlock keys")

    def dedicated_host_keys(self):
        """The dedicated private host keys that exist (any key type)."""
        return sorted(glob.glob(self.HOST_KEY_GLOB))

    @staticmethod
    def _new_host_key_type():
        # Ed25519 is not available in FIPS mode; ECDSA P-256 is.
        fips = (_read_text("/proc/sys/crypto/fips_enabled") or "").strip() == "1"
        return "ecdsa" if fips else "ed25519"

    def ensure_host_key(self):
        existing = self.dedicated_host_keys()
        if existing:
            return ("dedicated initramfs host key already present: %s"
                    % ", ".join(existing))
        ktype = self._new_host_key_type()
        path = self.HOST_KEY_GLOB.replace("*", ktype)
        self.runner.run(
            ["ssh-keygen", "-q", "-t", ktype, "-N", "", "-C",
             "%s initramfs host key" % PROG, "-f", path],
            desc="generate dedicated initramfs host key (%s)" % path,
        )
        return ("dracut-sshd uses /etc/ssh/dracut_ssh_host_*_key when present, "
                "so the system host keys stay out of the initramfs")

    def uses_dedicated_host_key(self):
        return bool(self.dedicated_host_keys())

    def host_key_fingerprints(self):
        out = []
        for key in self.dedicated_host_keys():
            rc, so, _ = self.runner.read(["ssh-keygen", "-lf", key + ".pub"])
            out.append(("initramfs (dedicated)", so.strip() if rc == 0 else "unreadable"))
        if not out:
            out.append(("initramfs (dedicated)", "not yet generated"))
            sys_pub = "/etc/ssh/ssh_host_ed25519_key.pub"
            if os.path.exists(sys_pub):
                rc, so, _ = self.runner.read(["ssh-keygen", "-lf", sys_pub])
                out.append(("system host key (would be reused until dedicated key exists)",
                            so.strip() if rc == 0 else "unreadable"))
        return out

    def dracut_conf(self, ip_param):
        """The dracut.conf.d snippet, a file dracut sources as shell.

        dracut-sshd adds itself to every image (its check() returns 0) but
        does not depend on a network module, so the generic "network" module
        is added here: it selects whatever this system uses (NetworkManager,
        systemd-networkd, legacy scripts). kernel_cmdline is appended to, not
        assigned, so settings of other snippets survive. The whole block is
        conditional on the sshd module being installed: dracut aborts when a
        module named in add_dracutmodules is missing, and a leftover copy of
        this file must never be able to break a kernel update."""
        lines = [
            "# Managed by %s %s - remote LUKS unlock over SSH." % (PROG, VERSION),
            "# Remove this file and rebuild the initramfs to undo.",
            "#",
            "# Inert unless the dracut-sshd module is installed, so a leftover",
            "# copy cannot make dracut fail on a missing module.",
            'if compgen -G "${dracutbasedir:-/usr/lib/dracut}/modules.d/[0-9][0-9]sshd"'
            ' > /dev/null; then',
            '    add_dracutmodules+=" network "',
        ]
        if ip_param:
            lines.append('    kernel_cmdline+=" rd.neednet=1 %s "' % ip_param)
        lines.append("fi")
        return "\n".join(lines)

    def configure_network(self, ip_param, port):
        # 1. The port. The sshd unit of dracut-sshd starts sshd with
        #    $SSHD_OPTS from this file, which the module copies into the
        #    image; without it sshd listens on 22 whatever --port says.
        state, text = read_state(self.SYSCONFIG)
        if state != "ok":
            text = "# Options for the sshd that runs inside the initramfs (%s).\n" % PROG
        body = set_shell_var(text, "SSHD_OPTS", 'SSHD_OPTS="-p %d"' % port)
        self.runner.write_file(self.SYSCONFIG, body, mode=0o644,
                               desc="initramfs sshd options")
        # 2. The network stack and, when managed here, the ip= settings.
        return self.runner.write_file(self.CONF, self.dracut_conf(ip_param),
                                      mode=0o644, desc="dracut config")

    def configured_port(self):
        """The port set for the initramfs sshd, or None if it is not set."""
        m = re.search(r'^[ \t]*SSHD_OPTS=.*?-p[ \t]*(\d+)', _read_text(self.SYSCONFIG) or "",
                      re.M)
        return int(m.group(1)) if m else None

    def no_network_note(self):
        return ("--no-network: ip= is not managed here; the initramfs has no "
                "network unless rd.neednet=1 ip=... is on the kernel command line")

    def configured_cmdline(self):
        text = _read_text(self.CONF) or ""
        m = re.search(r"(ip=[^\"'\s]+)", text)
        return m.group(1) if m else None

    def rebuild_initramfs(self):
        return self.runner.run(["dracut", "--force", "--regenerate-all"],
                               desc="rebuild all initramfs images (dracut)")

    def initramfs_path(self):
        rel = os.uname()[2]
        path = "/boot/initramfs-%s.img" % rel
        if os.path.exists(path):
            return path
        hits = sorted(glob.glob("/boot/initramfs-*.img"))
        return hits[-1] if hits else path

    def inspect_initramfs(self):
        path = self.initramfs_path()
        if not os.path.exists(path):
            return None, "initramfs image not found: %s" % path
        rc, so, se = self.runner.read(["lsinitrd", path])
        if rc == 127:
            return None, "lsinitrd not available"
        if rc == 126 or (rc != 0 and "permission" in se.lower()):
            return None, "cannot read %s (run as root)" % path
        if rc != 0:
            return None, "lsinitrd failed: %s" % se.strip()
        wanted = {"sshd": "usr/sbin/sshd", "authorized_keys": "authorized_keys",
                  "dracut host key": "dracut_ssh_host_"}
        found = {}
        for label, needle in wanted.items():
            found[label] = any(needle in line for line in so.splitlines())
        return found, path

    def connect_hint(self, port):
        # dracut-sshd does not ask by itself: its motd tells the user to run
        # the agent, and the command is put into the shell history.
        hint = (
            "After the next reboot the machine waits for the passphrase. Connect:\n"
            "  ssh -p %d root@<server-ip>\n"
            "and at the initramfs-ssh prompt run (arrow-up recalls it):\n"
            "  systemd-tty-ask-password-agent\n"
            "The session ends by itself once the disk is unlocked." % port)
        return hint + (_PORT_22_NOTE if port == 22 else "")


class DebianBackend(Backend):
    family = "debian"
    pretty = "initramfs-tools + dropbear-initramfs (Dropbear in initramfs)"

    NEW_DIR = "/etc/dropbear/initramfs"
    OLD_DIR = "/etc/dropbear-initramfs"
    GRUB_DROPIN = "/etc/default/grub.d/99-luks-ssh-unlock.cfg"

    def _conf_dir(self):
        if os.path.isdir(self.NEW_DIR):
            return self.NEW_DIR
        if os.path.isdir(self.OLD_DIR):
            return self.OLD_DIR
        return self.NEW_DIR  # package not installed yet; use current path

    def required_packages(self):
        return ["dropbear-initramfs", "cryptsetup-initramfs"]

    def package_installed(self, name):
        rc, so, _ = self.runner.read(
            ["dpkg-query", "-W", "-f=${Status}", name])
        return rc == 0 and "install ok installed" in so

    def install_packages(self, packages):
        # --no-remove: apt must never resolve this by removing something.
        # dropbear-initramfs depends on initramfs-tools, which conflicts with
        # dracut; without the flag "-y" would swap the initramfs generator.
        try:
            return self.runner.run(
                ["apt-get", "-y", "--no-remove", "install"] + packages,
                desc="install %s" % ", ".join(packages),
                env={"DEBIAN_FRONTEND": "noninteractive"})
        except OpError as exc:
            raise OpError(str(exc) + "\nIf apt could not find the packages, run "
                          "'apt-get update' first. If it refused because packages "
                          "would be removed, this system does not build its "
                          "initramfs with initramfs-tools.")

    def images(self):
        out = []
        for image in sorted(glob.glob("/boot/initrd.img-*")):
            kver = os.path.basename(image)[len("initrd.img-"):]
            # backups (.bak, .dpkg-bak, .old-dkms) have no module directory
            if os.path.isdir("/lib/modules/%s" % kver):
                out.append((kver, image))
        return out

    def _grub_command(self):
        """The command that regenerates grub.cfg, or None when GRUB is not the
        boot loader here (systemd-boot with kernelstub, Raspberry Pi firmware)."""
        if not os.path.exists("/etc/default/grub"):
            return None
        if _which("update-grub"):
            return ["update-grub"]
        if _which("grub-mkconfig") and os.path.exists("/boot/grub/grub.cfg"):
            return ["grub-mkconfig", "-o", "/boot/grub/grub.cfg"]
        return None

    def blockers(self, ip_param):
        out = []
        if not self.package_installed("initramfs-tools"):
            generator = "dracut" if self.package_installed("dracut") else "another tool"
            out.append("this system builds its initramfs with %s, not initramfs-tools. "
                       "dropbear-initramfs depends on initramfs-tools, and installing "
                       "it would replace the initramfs generator" % generator)
            return out
        for tool in ("update-initramfs", "lsinitramfs"):
            if not _which(tool):
                out.append("required command not found: %s" % tool)
        if ip_param is not None and not self._grub_command():
            out.append("GRUB is not the boot loader here (no /etc/default/grub with "
                       "update-grub), so ip= cannot be added to the kernel command "
                       "line by this tool. Add '%s' with the boot loader's own tool "
                       "(kernelstub on Pop!_OS, cmdline.txt on Raspberry Pi OS) and "
                       "run install with --no-network" % ip_param)
        return out

    def authorized_keys_path(self):
        return os.path.join(self._conf_dir(), "authorized_keys")

    def write_authorized_keys(self, keys):
        d = self._conf_dir()
        self.runner.ensure_dir(d, mode=0o755)
        return self.runner.write_file(
            os.path.join(d, "authorized_keys"), "\n".join(keys), mode=0o600,
            desc="dedicated unlock keys")

    def ensure_host_key(self):
        # dropbear-initramfs generates and manages its own host keys, separate
        # from the system's. Nothing to do; they never touch the system keys.
        return ("dropbear-initramfs manages its own host keys under %s; the "
                "system host keys are not involved" % self._conf_dir())

    def uses_dedicated_host_key(self):
        return True  # inherent to dropbear-initramfs

    def host_key_fingerprints(self):
        out = []
        d = self._conf_dir()
        for keyname, label in (("dropbear_ed25519_host_key", "ed25519"),
                               ("dropbear_rsa_host_key", "rsa"),
                               ("dropbear_ecdsa_host_key", "ecdsa")):
            path = os.path.join(d, keyname)
            if not os.path.exists(path):
                continue
            rc, so, _ = self.runner.read(["dropbearkey", "-y", "-f", path])
            fp = "unreadable"
            if rc == 0:
                for line in so.splitlines():
                    if "Fingerprint" in line:
                        fp = line.strip()
                        break
            out.append(("initramfs dropbear %s" % label, fp))
        if not out:
            out.append(("initramfs dropbear host keys",
                        "generated on install / update-initramfs"))
        return out

    def _conf_file(self):
        """The file the dropbear hook copies into the image: `dropbear.conf`
        in the current layout, `config` in the old one (Debian 11, Ubuntu
        20.04 and older). Options written to the other name are ignored."""
        d = self._conf_dir()
        return os.path.join(d, "config" if d == self.OLD_DIR else "dropbear.conf")

    def configure_network(self, ip_param, port):
        # 1. Dropbear options: -I idle timeout, -j/-k no port forwarding,
        #    -p port, -s no password logins. The file is a conffile of the
        #    package with other settings in it (IFDOWN, the shutdown
        #    timeout), so only this one variable is changed.
        d = self._conf_dir()
        self.runner.ensure_dir(d, mode=0o755)
        conf = self._conf_file()
        state, text = read_state(conf)
        if state != "ok":
            text = "# Options for dropbear inside the initramfs (%s).\n" % PROG
        body = set_shell_var(text, "DROPBEAR_OPTIONS",
                             'DROPBEAR_OPTIONS="-I 600 -j -k -p %d -s"' % port)
        self.runner.write_file(conf, body, mode=0o644, desc="dropbear options")
        # 2. ip= on the kernel command line, via a grub.d drop-in (sourced by
        #    grub-mkconfig on Debian/Ubuntu), then regenerate grub.cfg.
        if ip_param:
            dropin = ('# Managed by %s %s\n'
                      'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX %s"\n'
                      % (PROG, VERSION, ip_param))
            self.runner.write_file(self.GRUB_DROPIN, dropin, mode=0o644,
                                   desc="kernel ip= drop-in")
            self._update_grub()
        return True

    def _update_grub(self):
        command = self._grub_command()
        if not command:
            raise OpError("GRUB is not available to regenerate its configuration")
        return self.runner.run(command, desc="regenerate grub.cfg")

    def configured_cmdline(self):
        text = _read_text(self.GRUB_DROPIN) or ""
        m = re.search(r"(ip=[^\"'\s]+)", text)
        return m.group(1) if m else None

    def configured_port(self):
        """The port set for dropbear in the initramfs, or None if unset."""
        m = re.search(r'^[ \t]*DROPBEAR_OPTIONS=.*?-p[ \t]*(\d+)',
                      _read_text(self._conf_file()) or "", re.M)
        return int(m.group(1)) if m else None

    def no_network_note(self):
        return ("--no-network: ip= is not managed here; without it on the kernel "
                "command line the initramfs uses DHCP on every interface")

    def rebuild_initramfs(self):
        return self.runner.run(["update-initramfs", "-u", "-k", "all"],
                               desc="rebuild initramfs (update-initramfs)")

    def initramfs_path(self):
        rel = os.uname()[2]
        path = "/boot/initrd.img-%s" % rel
        if os.path.exists(path):
            return path
        hits = sorted(glob.glob("/boot/initrd.img-*"))
        return hits[-1] if hits else path

    def inspect_initramfs(self):
        path = self.initramfs_path()
        if not os.path.exists(path):
            return None, "initramfs image not found: %s" % path
        rc, so, se = self.runner.read(["lsinitramfs", path])
        if rc == 127:
            return None, "lsinitramfs not available"
        if rc == 126 or (rc != 0 and "permission" in se.lower()):
            return None, "cannot read %s (run as root)" % path
        if rc != 0:
            return None, "lsinitramfs failed: %s" % se.strip()
        wanted = {"dropbear": "dropbear", "authorized_keys": "authorized_keys",
                  "cryptroot-unlock": "cryptroot-unlock"}
        found = {}
        for label, needle in wanted.items():
            found[label] = any(needle in line for line in so.splitlines())
        return found, path

    def connect_hint(self, port):
        hint = (
            "After the next reboot the machine waits for the passphrase. Connect:\n"
            "  ssh -p %d root@<server-ip>\n"
            "and at the prompt run:\n"
            "  cryptroot-unlock" % port)
        return hint + (_PORT_22_NOTE if port == 22 else "")


def make_backend(os_info, runner, reporter):
    if os_info.family == "rhel":
        return RhelBackend(os_info, runner, reporter)
    if os_info.family == "debian":
        return DebianBackend(os_info, runner, reporter)
    return None


# --------------------------------------------------------------------------- #
# Shared system facts (read-only)
# --------------------------------------------------------------------------- #
def detect_luks(runner):
    """Return (present, detail)."""
    entries = []
    crypttab = _read_text("/etc/crypttab") or ""
    for line in crypttab.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            entries.append(line.split()[0])
    rc, so, _ = runner.read(["lsblk", "-rno", "FSTYPE"])
    has_blk = rc == 0 and "crypto_LUKS" in so
    if entries:
        return True, "crypttab targets: %s" % ", ".join(entries)
    if has_blk:
        return True, "crypto_LUKS device present (not in /etc/crypttab)"
    return False, "no LUKS device found in /etc/crypttab or lsblk"


def is_root():
    return hasattr(os, "geteuid") and os.geteuid() == 0


# --------------------------------------------------------------------------- #
# audit
# --------------------------------------------------------------------------- #
def run_audit(backend, runner, reporter, os_info, as_json=False):
    findings = []

    def add(check, sev, title, detail="", fix=""):
        findings.append(Finding(check, sev, title, detail, fix))

    # Environment
    add("os", Severity.INFO, "Detected %s" % os_info.pretty,
        "family=%s  backend=%s" % (os_info.family, backend.pretty))
    if not is_root():
        add("privs", Severity.INFO, "Running without root",
            "Some checks (initramfs contents, 0600 key files) need root.",
            "re-run with sudo for a complete audit")

    # Is this a system the tool can configure?
    blockers = backend.blockers(None)
    for msg in blockers:
        add("support", Severity.HIGH, "This system cannot be configured by this tool",
            msg)

    # LUKS
    luks, detail = detect_luks(runner)
    if luks:
        add("luks", Severity.OK, "LUKS volume detected", detail)
    else:
        add("luks", Severity.WARN, "No LUKS volume detected", detail,
            "remote unlock is only useful on a machine with encrypted storage")

    # Packages
    missing = backend.missing_packages()
    if not missing:
        add("packages", Severity.OK, "Required packages installed",
            ", ".join(backend.required_packages()))
    else:
        if blockers:
            advice = "installing them here is not supported (see above)"
        else:
            advice = "run: %s install%s" % (PROG, backend.package_hint())
        add("packages", Severity.WARN, "Missing packages: %s" % ", ".join(missing),
            "required: %s" % ", ".join(backend.required_packages()), advice)

    # Authorized keys
    akpath = backend.authorized_keys_path()
    ak = _read_text(akpath)
    if ak is None:
        add("authkeys", Severity.WARN, "No unlock key configured",
            "expected a dedicated key at %s" % akpath,
            "run: %s install --pubkey '<ssh-ed25519 ...>'" % PROG)
    else:
        keys, key_errors = parse_pubkeys(ak)
        if not keys:
            add("authkeys", Severity.HIGH, "Unlock key file has no valid key",
                "%s does not contain a usable SSH public key" % akpath)
        else:
            if key_errors:
                add("authkeys", Severity.WARN,
                    "Unlock key file has %d unusable line(s)" % len(key_errors),
                    "\n".join(key_errors))
            mode = file_mode(akpath)
            if mode is not None and mode & 0o077:
                add("authkeys", Severity.WARN,
                    "Unlock key file is group/world accessible",
                    "%s mode is %s" % (akpath, oct(mode)),
                    "chmod 600 %s" % akpath)
            else:
                add("authkeys", Severity.OK,
                    "Dedicated unlock keys present (%d)" % len(keys),
                    "%s: %s" % (akpath, ", ".join(key_label(k) for k in keys)))
            if akpath.endswith("/root/.ssh/authorized_keys"):
                add("authkeys", Severity.HIGH,
                    "Unlock key is root's main authorized_keys",
                    "this also grants root SSH to the running system")

    # Host key isolation
    if backend.uses_dedicated_host_key():
        add("hostkey", Severity.OK, "Initramfs uses a dedicated host key",
            "system private host keys are not placed in /boot")
    else:
        add("hostkey", Severity.WARN,
            "Initramfs would reuse the system SSH host key",
            "the system's private host key would sit in the unencrypted /boot",
            "generate a dedicated key: %s install (does this automatically)" % PROG)
    for label, fp in backend.host_key_fingerprints():
        add("fingerprint", Severity.INFO, "Host key fingerprint - %s" % label, fp,
            "pin this; never connect with StrictHostKeyChecking=no")

    # Kernel cmdline / networking
    cfg_ip = backend.configured_cmdline()
    live = _read_text("/proc/cmdline") or ""
    if cfg_ip:
        add("network", Severity.OK, "Boot networking configured", cfg_ip)
    elif "ip=" in live:
        add("network", Severity.INFO, "ip= present on the live cmdline",
            "but no managed config found; install would add one")
    else:
        add("network", Severity.WARN, "No boot-time network configuration",
            "the initramfs needs an address to be reachable",
            "run: %s install --ip <addr/prefix> --interface <if> [--gateway <gw>]"
            % PROG)

    # Initramfs image contents
    found, info = backend.inspect_initramfs()
    if found is None:
        add("initramfs", Severity.INFO, "Initramfs image not inspected", info)
    else:
        missing_bits = [k for k, v in found.items() if not v]
        if not missing_bits:
            add("initramfs", Severity.OK, "Initramfs contains the unlock pieces",
                "image: %s\n%s" % (info, ", ".join(sorted(found))))
        else:
            add("initramfs", Severity.WARN,
                "Initramfs missing: %s" % ", ".join(sorted(missing_bits)),
                "image: %s" % info,
                "run: %s install  then rebuild" % PROG)

    # Output
    if as_json:
        worst = max((f.severity for f in findings), default=Severity.OK)
        payload = {
            "tool": PROG, "version": VERSION,
            "os": {"id": os_info.id, "version": os_info.version_id,
                   "family": os_info.family, "backend": backend.pretty},
            "worst_severity": SEV_LABEL[worst].lower(),
            "findings": [f.as_dict() for f in findings],
        }
        reporter.out(json.dumps(payload, indent=2))
    else:
        reporter.section("Audit: remote LUKS unlock over SSH")
        for f in findings:
            reporter.finding(f)
        counts = {}
        for f in findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        summary = "  ".join(
            "%s:%d" % (SEV_LABEL[s], counts[s])
            for s in sorted(counts, reverse=True))
        reporter.section("Summary")
        reporter.out("  " + summary)

    worst = max((f.severity for f in findings), default=Severity.OK)
    if worst >= Severity.HIGH:
        return 2
    if worst >= Severity.WARN:
        return 1
    return 0


# --------------------------------------------------------------------------- #
# install
# --------------------------------------------------------------------------- #
def _as_list(value):
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _report_replaced_keys(reporter, path, new_keys):
    """The key file is managed as a whole: it ends up holding exactly the keys
    given. Say which existing keys that removes, so it never happens quietly."""
    state, text = read_state(path)
    if state != "ok":
        return
    existing, _ = parse_pubkeys(text)
    keep = {key_ident(k) for k in new_keys}
    dropped = [k for k in existing if key_ident(k) not in keep]
    if dropped:
        reporter.warn("%s is replaced as a whole: %d existing key(s) will be "
                      "removed (%s); pass them again to keep them"
                      % (path, len(dropped), ", ".join(key_label(k) for k in dropped)))


def run_install(backend, runner, reporter, os_info, args):
    reporter.section("Install plan: remote LUKS unlock over SSH")
    reporter.out("  system : %s" % os_info.pretty)
    reporter.out("  backend: %s" % backend.pretty)
    reporter.out("  mode   : %s" % ("APPLY (writing changes)" if runner.apply
                                    else "dry-run (no changes; pass --apply)"))

    if runner.apply and not is_root():
        reporter.err("--apply needs root privileges. Re-run with sudo.")
        return 1

    # Resolve the unlock keys. Every key given is installed; a line that is
    # not a usable key is an error, never skipped.
    keys, key_errors = collect_keys(_as_list(getattr(args, "pubkey", None)),
                                    _as_list(getattr(args, "authorized_keys", None)))
    for msg in key_errors:
        reporter.err(msg)
    if key_errors or not keys:
        reporter.err("valid SSH public keys are required (--pubkey '<ssh-ed25519 "
                     "...>' and/or --authorized-keys FILE; both may be repeated)")
        return 1
    reporter.out("  keys   : %d (%s)" % (len(keys), ", ".join(key_label(k) for k in keys)))
    for line in keys:
        if key_forbids_pty(line):
            reporter.warn("key '%s' forbids a terminal (no-pty/restrict); the unlock "
                          "prompt needs one" % key_label(line))

    # Resolve networking. One of --ip, --dhcp or --no-network must be chosen:
    # an initramfs without a network is not reachable, so leaving the network
    # out has to be a decision, not an omission.
    ip = getattr(args, "ip", None)
    dhcp = bool(getattr(args, "dhcp", False))
    interface = getattr(args, "interface", None)
    if not ip and not dhcp and not getattr(args, "no_network", False):
        reporter.err("choose the boot network: --ip ADDR/PREFIX --interface IF "
                     "[--gateway GW], --dhcp, or --no-network to leave it alone")
        return 1
    try:
        ip_param, net_warnings = build_network_plan(
            ip, getattr(args, "gateway", None), interface, dhcp)
    except ValueError as exc:
        reporter.err(str(exc))
        return 1
    for msg in net_warnings:
        reporter.warn(msg)
    if interface and not os.path.exists("/sys/class/net/%s" % interface):
        reporter.warn("interface %s does not exist on the running system; check "
                      "the name (it is normally the same in the initramfs)" % interface)
    if ip_param is None:
        reporter.warn(backend.no_network_note())

    # Can this system be handled at all? Asked before the first change, so a
    # refusal leaves the machine exactly as it was.
    blockers = backend.blockers(ip_param)
    for msg in blockers:
        reporter.err(msg)
    if blockers:
        reporter.err("nothing was changed")
        return 1

    # Preflight: LUKS present?
    luks, detail = detect_luks(runner)
    if not luks:
        if runner.apply and not args.force:
            reporter.err("no LUKS volume detected (%s). Use --force to proceed anyway."
                         % detail)
            return 1
        reporter.warn("no LUKS volume detected (%s)" % detail)

    try:
        # 1. packages
        reporter.step("Packages")
        missing = backend.missing_packages()
        if missing:
            backend.install_packages(missing)
        else:
            reporter.ok("required packages already installed")

        # 2. dedicated unlock keys
        reporter.step("Unlock keys")
        _report_replaced_keys(reporter, backend.authorized_keys_path(), keys)
        backend.write_authorized_keys(keys)

        # 3. dedicated initramfs host key
        reporter.step("Initramfs host key")
        note = backend.ensure_host_key()
        reporter.ok(note)

        # 4. SSH port and boot networking. Always run: the port and the
        #    initramfs modules are needed even when ip= is managed elsewhere.
        reporter.step("SSH and network settings")
        if ip_param is not None:
            reporter.out("  ip parameter: %s" % ip_param)
        backend.configure_network(ip_param, args.port)

        # 5. rebuild initramfs
        reporter.step("Rebuild initramfs")
        backend.rebuild_initramfs()

    except OpError as exc:
        reporter.err(str(exc))
        return 1

    # 6. verify + fingerprints + hint
    reporter.step("Verification")
    if runner.apply:
        found, info = backend.inspect_initramfs()
        if found is None:
            reporter.warn("could not inspect image: %s" % info)
        else:
            missing_bits = [k for k, v in found.items() if not v]
            if missing_bits:
                reporter.warn("image missing: %s (%s)"
                              % (", ".join(sorted(missing_bits)), info))
            else:
                reporter.ok("image contains the unlock pieces (%s)" % info)
    else:
        reporter.dry("rebuild then inspect the initramfs image")

    reporter.section("Initramfs host key fingerprint (pin this)")
    for label, fp in backend.host_key_fingerprints():
        reporter.out("  %-28s %s" % (label + ":", fp))

    reporter.section("Next steps")
    reporter.out(backend.connect_hint(args.port))
    if not runner.apply:
        reporter.out("")
        reporter.out("This was a dry run. Re-run with --apply (as root) to make "
                     "changes, and test in a VM/snapshot before a remote reboot.")
    return 0


# --------------------------------------------------------------------------- #
# show
# --------------------------------------------------------------------------- #
def run_show(backend, runner, reporter, os_info):
    reporter.section("Status")
    reporter.out("  system      : %s" % os_info.pretty)
    reporter.out("  family      : %s" % os_info.family)
    reporter.out("  backend     : %s" % backend.pretty)
    luks, detail = detect_luks(runner)
    reporter.out("  luks        : %s (%s)" % ("yes" if luks else "no", detail))
    missing = backend.missing_packages()
    reporter.out("  packages    : %s"
                 % ("all installed" if not missing else "missing " + ", ".join(missing)))
    reporter.out("  unlock key  : %s" % backend.authorized_keys_path())
    reporter.out("  cmdline     : %s" % (backend.configured_cmdline() or "(not configured)"))
    reporter.section("Host key fingerprints")
    for label, fp in backend.host_key_fingerprints():
        reporter.out("  %-28s %s" % (label + ":", fp))
    return 0


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def build_parser():
    # Common flags accepted both before and after the subcommand. The copies on
    # the subparsers use SUPPRESS so that, when absent after the subcommand,
    # they do not overwrite a value given before it.
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--no-color", action="store_true",
                        default=argparse.SUPPRESS, help="disable coloured output")
    common.add_argument("-v", "--verbose", action="store_true",
                        default=argparse.SUPPRESS,
                        help="print the commands being run")

    p = argparse.ArgumentParser(
        prog=PROG,
        description="Audit and configure remote LUKS unlocking over SSH in the "
                    "initramfs (RHEL and Debian families).",
        epilog="This tool was written without live OS testing. Audit is "
               "read-only; install is a dry-run unless --apply is given.")
    p.add_argument("--version", action="version",
                   version="%s %s" % (PROG, VERSION))
    p.add_argument("--no-color", action="store_true", help="disable coloured output")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="print the commands being run")
    sub = p.add_subparsers(dest="command")

    pa = sub.add_parser("audit", parents=[common],
                        help="read-only health/security audit")
    pa.add_argument("--json", action="store_true", help="machine-readable output")

    pi = sub.add_parser("install", parents=[common],
                        help="configure remote unlock (dry-run by default)")
    pi.add_argument("--apply", action="store_true",
                    help="actually make changes (otherwise dry-run)")
    pi.add_argument("--pubkey", action="append", metavar="KEY",
                    help="SSH public key allowed to unlock (repeatable)")
    pi.add_argument("--authorized-keys", action="append", metavar="FILE",
                    help="file with public keys, one per line (repeatable). The "
                         "unlock key file is replaced as a whole by the keys "
                         "given here and with --pubkey")
    pi.add_argument("--port", type=port_arg, default=DEFAULT_PORT,
                    help="SSH port in the initramfs (default %d)" % DEFAULT_PORT)
    net = pi.add_mutually_exclusive_group(required=True)
    net.add_argument("--ip", metavar="ADDR/PREFIX",
                     help="static IPv4 address, e.g. 10.0.0.5/24 (needs --interface)")
    net.add_argument("--dhcp", action="store_true", help="use DHCP in the initramfs")
    net.add_argument("--no-network", action="store_true",
                     help="leave boot networking alone (ip= is configured elsewhere)")
    pi.add_argument("--gateway", metavar="ADDR", help="default gateway for --ip")
    pi.add_argument("--interface", metavar="IF",
                    help="network interface, e.g. eth0 (required with --ip)")
    pi.add_argument("--force", action="store_true",
                    help="proceed with --apply even if no LUKS volume is detected")

    sub.add_parser("show", parents=[common],
                   help="show detection, paths and host-key fingerprints")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    reporter = Reporter(use_color=not args.no_color, verbose=args.verbose)

    if not args.command:
        build_parser().print_help()
        return 0

    os_info = OsInfo(parse_os_release())
    apply = getattr(args, "apply", False)
    runner = Runner(reporter, apply=apply)
    backend = make_backend(os_info, runner, reporter)

    if backend is None:
        reporter.err("unsupported distribution: ID=%r ID_LIKE=%r"
                     % (os_info.id, " ".join(os_info.id_like)))
        reporter.err("supported: RHEL family (%s) and Debian family (%s)"
                     % (", ".join(sorted(RHEL_IDS)), ", ".join(sorted(DEB_IDS))))
        return 3

    if args.command == "audit":
        return run_audit(backend, runner, reporter, os_info, as_json=args.json)
    if args.command == "install":
        return run_install(backend, runner, reporter, os_info, args)
    if args.command == "show":
        return run_show(backend, runner, reporter, os_info)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.stderr.write("\ninterrupted\n")
        sys.exit(130)
    except OpError as exc:
        sys.stderr.write("error: %s\n" % exc)
        sys.exit(1)
