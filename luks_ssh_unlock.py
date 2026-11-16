#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
luks-ssh-unlock - set up, check and remove remote LUKS unlocking over SSH in
the initramfs, on RHEL-family and Debian-family Linux systems.

When a machine with an encrypted root volume reboots, someone has to type the
LUKS passphrase before it can continue. This tool puts a small SSH server into
the initramfs, so that an operator can connect over the network and enter the
passphrase instead of standing at the console.

Each distribution family is handled with its own, packaged mechanism:

    RHEL family (RHEL, AlmaLinux, Rocky, CentOS Stream, Fedora, Oracle Linux)
        dracut + dracut-sshd: OpenSSH inside the initramfs
    Debian family (Debian, Ubuntu, Mint, ...) with initramfs-tools
        dropbear-initramfs + cryptsetup-initramfs: Dropbear inside the initramfs

Commands
--------
    audit      read-only report on an existing setup (exit 0, 1 or 2)
    install    set it up; a dry run unless --apply is given
    uninstall  remove it again; a dry run unless --apply is given
    show       detection, paths and host key fingerprints

What install guarantees
-----------------------
* Nothing is changed without --apply, and a system the tool cannot handle is
  refused before the first change.
* Every value is validated before it is written; the files it writes are
  sourced by a shell as root.
* A file is backed up before it changes and left alone when it would not.
* The unlock keys live in a dedicated file, never in root's authorized_keys.
* The initramfs gets its own host key; the system's private host keys stay out
  of the unencrypted /boot.
* No existing initramfs image is overwritten in place. On the RHEL family a new
  image is built next to the old one, checked, and only then swapped in.
* The result is checked by content, for every bootable kernel: the SSH server,
  the keys, the host key and the settings must be in the image. If they are
  not, the command fails, and the settings it wrote are rolled back.
* Host key checking is never switched off: the fingerprint and the known_hosts
  line to pin are printed.

Status
------
The logic is covered by tests that simulate both families, and the parts that
only read have been run on AlmaLinux 9. `install --apply` has NOT yet been run
on a real system. Run `audit`, read the plan of a dry-run `install`, and try it
in a virtual machine or on a snapshot before relying on it for a machine you
cannot reach at the console.

Requires Python 3.6+ (standard library only).
"""


import argparse
import base64
import binascii
import datetime
import glob
import hashlib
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
VERSION = "0.9.0"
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


class ImageUnreadable(OpError):
    """An initramfs image could not be listed (no permission, no tool)."""


class Runner(object):
    """Runs read operations always; gates mutating operations behind `apply`."""

    def __init__(self, reporter, apply=False):
        self.reporter = reporter
        self.apply = apply
        # (path, backup or None, may be rolled back) for every file changed.
        self.journal = []

    def rollback(self):
        """Undo the file changes of this run that were made with
        rollback=True, newest first: a changed file gets its previous content
        back, a created one is removed. Returns the paths that were undone."""
        undone = []
        for path, backup, wanted in reversed(self.journal):
            if not wanted:
                continue
            try:
                if backup:
                    os.replace(backup, path)
                else:
                    os.unlink(path)
                undone.append(path)
            except OSError as exc:
                self.reporter.warn("could not undo the change to %s: %s" % (path, exc))
        self.journal = []
        return undone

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

    def remove_file(self, path, desc=None):
        """Delete a file this tool manages. Returns True when there was (or,
        in a dry run, is) such a file."""
        if not os.path.lexists(path):
            return False
        if not self.apply:
            self.reporter.dry("remove %s" % path)
            return True
        os.unlink(path)
        self.reporter.ok("removed %s" % (desc or path))
        return True

    def write_file(self, path, content, mode=0o644, desc=None, rollback=True):
        """Write `content` to `path` atomically, with mode `mode`.

        Returns True when the file was (or, in a dry run, would be) changed
        and False when it is already current: an unchanged file is neither
        rewritten nor backed up, so repeated runs leave no trail. A file that
        does change is backed up first, and if the backup cannot be made the
        original is left untouched (OpError). The change is recorded so that
        rollback() can undo it; pass rollback=False for files that should
        survive a failed run."""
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
        self.journal.append((path, backup, rollback))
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


def _free_bytes(path):
    """Bytes available to an unprivileged writer on the filesystem of `path`
    (the conservative figure: root's reserve is not counted)."""
    st = os.statvfs(path)
    return st.f_bavail * st.f_frsize


def _remove_quiet(path):
    try:
        os.unlink(path)
    except OSError:
        pass


def _mib(size):
    return "%d MiB" % ((size + (1 << 20) - 1) >> 20)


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


def key_idents(text):
    """The set of keys (type, blob) in authorized_keys-style text."""
    keys, _ = parse_pubkeys(text or "")
    return {key_ident(k) for k in keys}


def sha256_fingerprint(line):
    """The fingerprint OpenSSH prints for a public key line ("SHA256:..."),
    or None when the line is not a key. Computed here so that it is the same
    for OpenSSH and Dropbear keys, whatever their tools print."""
    ident = key_ident(line or "")
    if not ident:
        return None
    try:
        blob = base64.b64decode(ident[1].encode("ascii"), validate=True)
    except (binascii.Error, ValueError):
        return None
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii")
    return "SHA256:" + digest.rstrip("=")


_CPIO_LINE = re.compile(
    r"^[-dlcbps][-rwxsStT]{9}[.+]?\s+\d+\s+\S+\s+\S+\s+(\d+)(?:,\s*\d+)?\s+"
    r"[A-Za-z]{3}\s+\d+\s+(?:\d{4}|\d\d:\d\d)\s+(.+)$")


def parse_cpio_listing(text):
    """Parse the `ls -l` style listing of an initramfs (lsinitrd, lsinitramfs
    -l). Returns {path: size in bytes}. A symlink is listed under its own
    name; a leading "./" is dropped. Lines that are not file entries (the
    headers lsinitrd prints) are ignored."""
    out = {}
    for line in text.splitlines():
        m = _CPIO_LINE.match(line)
        if not m:
            continue
        name = m.group(2)
        if line[0] == "l" and " -> " in name:
            name = name.split(" -> ", 1)[0]
        if name.startswith("./"):
            name = name[2:]
        out[name] = int(m.group(1))
    return out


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
        self.skip_space_check = False  # --skip-space-check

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

    def key_sources(self):
        """[(path, kind)] in the order the initramfs SSH package looks for
        keys; kind is "dedicated" or "root-main" (root's own authorized_keys)."""
        raise NotImplementedError

    # What the initramfs does about the network when no ip= is given.
    DEFAULT_BOOT_NETWORK = "none"

    def ensure_host_key(self):
        """Ensure a dedicated initramfs host key exists. Returns a note str."""
        raise NotImplementedError

    def host_public_keys(self):
        """The host keys the initramfs SSH server will present, as a list of
        (label, public key line or None, note)."""
        raise NotImplementedError

    def host_key_fingerprints(self):
        """[(label, text)] for display: the SHA256 fingerprint of each host
        key, or the reason there is none to show."""
        out = []
        for label, line, note in self.host_public_keys():
            fingerprint = sha256_fingerprint(line) if line else None
            if fingerprint:
                out.append((label, "%s (%s)" % (fingerprint, key_ident(line)[0])))
            else:
                out.append((label, note or "unreadable"))
        return out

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

    def default_kernel(self):
        """The kernel version the boot loader starts by default, if known."""
        return None

    def _list_image(self, argv, image):
        """Run a listing command for `image`; return {path: size}. Raises
        ImageUnreadable when the image cannot be read."""
        rc, so, se = self.runner.read(argv)
        if rc == 127:
            raise ImageUnreadable("%s is not available" % argv[0])
        if rc != 0:
            if rc == 126 or "permission" in (se + so).lower():
                reason = "permission denied (run as root)"
            else:
                reason = (se.strip().splitlines() or ["exit code %d" % rc])[-1]
            raise ImageUnreadable("cannot read %s: %s" % (image, reason))
        names = parse_cpio_listing(so)
        if not names:
            raise ImageUnreadable("%s printed no file list for %s" % (argv[0], image))
        return names

    def verify_image(self, image):
        """Compare one initramfs image with the configuration on the system.
        Returns the list of problems (empty when a remote unlock would work
        with this image). Raises ImageUnreadable when it cannot be read."""
        raise NotImplementedError

    def verify_images(self):
        """Check the image of every bootable kernel: any of them may be the
        one that boots next. Returns [(kernel, image, problems)]."""
        return [(kver, image, self.verify_image(image)) for kver, image in self.images()]

    def rebuild_and_verify(self):
        """Rebuild the initramfs images and check them. Returns the result of
        verify_images(), or None in a dry run."""
        self.rebuild_initramfs()
        if not self.runner.apply:
            return None
        return self.verify_images()

    def after_install_notes(self):
        """Things the user should know once the install has succeeded."""
        return []

    def install_missing_packages(self):
        missing = self.missing_packages()
        if missing:
            self.install_packages(missing)
        else:
            self.reporter.ok("required packages already installed")

    def write_keys_step(self, keys):
        _report_replaced_keys(self.reporter, self.authorized_keys_path(), keys)
        self.write_authorized_keys(keys)

    def apply_install(self, keys, ip_param, port):
        """Carry out the install in the order that is safe for this backend
        and return what rebuild_and_verify() returned."""
        raise NotImplementedError

    def verify_image_clean(self, image):
        """The opposite check, for uninstall: the problems are the pieces of
        the SSH setup that are still in the image."""
        raise NotImplementedError

    def apply_uninstall(self, purge_keys):
        """Remove the settings and the SSH package, rebuild the images and
        return [(kernel, image, what is still inside)], or None in a dry run."""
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
                                      desc="dedicated unlock keys", rollback=False)

    def key_sources(self):
        return [(self.ROOT_DEDICATED, "dedicated"), (self.ETC_DEDICATED, "dedicated"),
                (self.ROOT_MAIN, "root-main")]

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

    @staticmethod
    def _host_key_type_of(path):
        m = re.search(r"dracut_ssh_host_(\w+)_key$", path)
        return m.group(1) if m else "?"

    def host_public_keys(self):
        out = []
        for key in self.dedicated_host_keys():
            state, text = read_state(key + ".pub")
            line = text.strip() if state == "ok" and text.strip() else None
            out.append(("initramfs host key", line,
                        None if line else "%s.pub is %s" % (key, state)))
        if not out:
            out.append(("initramfs host key", None,
                        "not generated yet (until then dracut-sshd would use the "
                        "system's own host keys)"))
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
            "# `%s uninstall` removes it again." % PROG,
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

    # -- rebuilding the images safely ------------------------------------- #
    IMAGE_NEW = ".%s.new" % MARK        # a new image, before it is checked
    IMAGE_PREVIOUS = ".%s.bak" % MARK   # the image that was replaced
    TMPDIR = "/var/tmp"                 # where dracut stages an image

    def space_problems(self, targets):
        """Why the new images might not fit, as a list of messages (empty
        when there is room). A build that runs out of space is the dangerous
        case, so it is ruled out before anything is started.

        Needed next to the old images: room for every new one (the old ones
        stay until all new ones are verified, and afterwards as the kept
        previous image). Needed in dracut's staging directory: the unpacked
        tree plus the packed image of the largest one, estimated at five
        times its size."""
        sizes = [os.path.getsize(image) for _kver, image in targets]
        margin = 32 << 20
        need_boot = sum(size + margin for size in sizes)
        need_tmp = 5 * max(sizes) + 2 * margin
        boot_dir = os.path.dirname(targets[0][1])
        free_boot, free_tmp = _free_bytes(boot_dir), _free_bytes(self.TMPDIR)
        problems = []
        if os.stat(boot_dir).st_dev == os.stat(self.TMPDIR).st_dev:
            if free_boot < need_boot + need_tmp:
                problems.append("%s and %s are on one filesystem with %s free; about "
                                "%s are needed" % (boot_dir, self.TMPDIR, _mib(free_boot),
                                                   _mib(need_boot + need_tmp)))
        else:
            if free_boot < need_boot:
                problems.append("%s has %s free; about %s are needed for the new images"
                                % (boot_dir, _mib(free_boot), _mib(need_boot)))
            if free_tmp < need_tmp:
                problems.append("%s has %s free; about %s are needed to build an image"
                                % (self.TMPDIR, _mib(free_tmp), _mib(need_tmp)))
        return problems

    def _swap_in(self, image, keep_previous=True):
        """Put the verified new image in place of `image`, keeping the old one.
        The old image is hard-linked (no copy, no extra space) and the new
        one renamed over it, which either happens completely or not at all."""
        new, previous = image + self.IMAGE_NEW, image + self.IMAGE_PREVIOUS
        if not keep_previous:
            os.replace(new, image)
            _remove_quiet(previous)
            _fsync_dir(os.path.dirname(image))
            self.reporter.ok("%s replaced" % image)
            return
        _remove_quiet(previous)
        try:
            os.link(image, previous)
        except OSError:
            try:
                shutil.copy2(image, previous)  # a filesystem without hard links
            except OSError as exc:
                _remove_quiet(previous)
                raise OpError("cannot keep the current image %s (%s); it was not "
                              "replaced" % (image, exc))
        os.replace(new, image)
        _fsync_dir(os.path.dirname(image))
        self.reporter.ok("%s replaced; the previous image is kept as %s"
                         % (image, previous))

    def rebuild_and_verify(self, check=None, keep_previous=True):
        """Build every image under another name, check it, then swap it in.

        Not `dracut --force --regenerate-all`: dracut copies the new image
        over the existing one and deletes that file when the copy fails, one
        kernel after another, so a full /boot could leave the machine with no
        initramfs at all. Here no existing image is touched until every new
        one has been built and has passed verify_image(); a failure before
        that point leaves the system exactly as it was."""
        targets = self.images()
        if not targets:
            raise OpError("no initramfs image found to rebuild")
        short = self.space_problems(targets)
        if short and self.skip_space_check:
            self.reporter.warn("space check skipped: %s" % "; ".join(short))
        elif short:
            raise OpError("not enough free space to rebuild the initramfs safely: %s. "
                          "Free some space (old kernels, package caches) or, if you "
                          "know better, pass --skip-space-check" % "; ".join(short))
        if not self.runner.apply:
            fate = ("the current one is kept as *%s" % self.IMAGE_PREVIOUS
                    if keep_previous else "the current one is not kept")
            for kver, image in targets:
                self.reporter.dry("build a new image for kernel %s next to %s, verify "
                                  "it, then swap it in (%s)" % (kver, image, fate))
            return None
        built = []
        try:
            for kver, image in targets:
                new = image + self.IMAGE_NEW
                _remove_quiet(new)
                built.append(new)
                self.runner.run(["dracut", "--force", new, kver],
                                desc="build a new initramfs for kernel %s" % kver)
                problems = (check or self.verify_image)(new)
                if problems:
                    raise OpError("the new image for kernel %s failed the check and "
                                  "was not installed: %s" % (kver, "; ".join(problems)))
                self.reporter.ok("new image for kernel %s verified" % kver)
            for _kver, image in targets:
                self._swap_in(image, keep_previous)
        finally:
            for new in built:
                _remove_quiet(new)  # gone already after a successful swap
        # Kept images of kernels that were removed since would only pile up.
        keep = {image + self.IMAGE_PREVIOUS for _kver, image in targets if keep_previous}
        pattern = os.path.join(os.path.dirname(targets[0][1]),
                               "initramfs-*.img" + self.IMAGE_PREVIOUS)
        for path in glob.glob(pattern):
            if path not in keep:
                _remove_quiet(path)
        return [(kver, image, []) for kver, image in targets]

    def apply_install(self, keys, ip_param, port):
        """Keys and host key first, the package after them.

        dracut-sshd adds itself to every image from the moment it is
        installed, and without dedicated files it takes root's
        authorized_keys and the system's host keys. With the dedicated files
        already in place there is no such window, whatever fails later, and
        the settings written afterwards are inert without the package."""
        step = self.reporter.step
        step("Unlock keys")
        self.write_keys_step(keys)
        step("Initramfs host key")
        self.reporter.ok(self.ensure_host_key())
        step("Packages")
        self.install_missing_packages()
        step("SSH and network settings")
        self.configure_network(ip_param, port)
        step("Rebuild and verify the initramfs")
        return self.rebuild_and_verify()

    def verify_image_clean(self, image):
        names = self._list_image(["lsinitrd", image], image)
        left = []
        if any(re.search(r"(^|/)s?bin/sshd$", n) for n in names):
            left.append("sshd is still in the image")
        if "root/.ssh/authorized_keys" in names:
            left.append("authorized_keys is still in the image")
        return left

    def apply_uninstall(self, purge_keys):
        step = self.reporter.step
        step("Package")
        if self.package_installed("dracut-sshd"):
            self.runner.run([self._pkg_mgr(), "-y", "remove", "dracut-sshd"],
                            desc="remove dracut-sshd")
        else:
            self.reporter.ok("dracut-sshd is not installed")
        step("Settings")
        removed = [self.runner.remove_file(path) for path in (self.CONF, self.SYSCONFIG)]
        if not any(removed):
            self.reporter.ok("no settings of this tool are present")
        if purge_keys:
            step("Keys")
            doomed = [self.ETC_DEDICATED, self.ROOT_DEDICATED]
            for key in self.dedicated_host_keys():
                doomed += [key, key + ".pub"]
            if not any([self.runner.remove_file(path) for path in doomed]):
                self.reporter.ok("no dedicated keys are present")
        step("Rebuild the initramfs without the SSH server")
        # The replaced images hold the SSH setup, host key included: not kept.
        return self.rebuild_and_verify(check=self.verify_image_clean, keep_previous=False)

    def after_install_notes(self):
        notes = ["The images that were replaced are kept in /boot as *%s; delete "
                 "them once a reboot with a remote unlock has worked."
                 % self.IMAGE_PREVIOUS]
        if self.configured_cmdline():
            notes.append("The initramfs brings the network up with the settings above, "
                         "and the running system may keep that connection. Give it the "
                         "address the system itself uses, and look at the network "
                         "after the first reboot.")
        return notes

    def default_kernel(self):
        rc, so, _ = self.runner.read(["grubby", "--default-kernel"])
        name = os.path.basename(so.strip()) if rc == 0 else ""
        return name[len("vmlinuz-"):] if name.startswith("vmlinuz-") else None

    def _image_file(self, image, name):
        """The content of one file inside the image, or None."""
        rc, so, _ = self.runner.read(["lsinitrd", "-f", name, image])
        return so if rc == 0 else None

    def verify_image(self, image):
        names = self._list_image(["lsinitrd", image], image)
        problems = []

        if not any(re.search(r"(^|/)s?bin/sshd$", n) for n in names):
            problems.append("sshd is not in the image")

        # Keys: the image must hold exactly the keys of the dedicated file.
        # Comparing content also catches an image built before the last
        # change, and one that took root's own authorized_keys.
        key_file = self.authorized_keys_path()
        inside = "root/.ssh/authorized_keys"
        if inside not in names:
            problems.append("no authorized_keys in the image")
        elif key_idents(self._image_file(image, inside)) != key_idents(_read_text(key_file)):
            problems.append("the keys in the image are not the keys of %s" % key_file)

        # Host keys: dracut-sshd installs a dedicated key under the standard
        # name (etc/ssh/ssh_host_<type>_key), so the file name says nothing;
        # only the public key tells which key is inside.
        dedicated = {}
        for key in self.dedicated_host_keys():
            dedicated[self._host_key_type_of(key)] = key_ident(_read_text(key + ".pub") or "")
        in_image = sorted(m.group(1) for m in
                          (re.match(r"^etc/ssh/ssh_host_(\w+)_key$", n) for n in names) if m)
        if not in_image:
            problems.append("no SSH host key in the image")
        for ktype in in_image:
            if ktype not in dedicated:
                problems.append("the image carries the system's own %s host key, not "
                                "a dedicated one" % ktype)
                continue
            got = key_ident(self._image_file(image, "etc/ssh/ssh_host_%s_key.pub" % ktype) or "")
            if got is None or got != dedicated[ktype]:
                problems.append("the %s host key in the image is not the dedicated one"
                                % ktype)
        for ktype in sorted(set(dedicated) - set(in_image)):
            problems.append("the dedicated %s host key is not in the image" % ktype)

        # Network. The stack must be there; the settings are only checked
        # when they are managed here.
        if not any(re.search(r"(^|/)(NetworkManager|systemd-networkd|wickedd|connmand|"
                             r"dhclient|ifup)$", n) for n in names):
            problems.append("no network stack in the image")
        ip_param = self.configured_cmdline()
        if ip_param:
            cmdline = "etc/cmdline.d/01-default.conf"
            tokens = (self._image_file(image, cmdline) or "").split() if cmdline in names else []
            if ip_param not in tokens or "rd.neednet=1" not in tokens:
                problems.append("the boot network settings (%s) are not in the image"
                                % ip_param)

        # Port: without the options file sshd listens on 22.
        port = self.configured_port()
        if port is not None and port != 22:
            sysconfig = "etc/sysconfig/dracut-sshd"
            text = self._image_file(image, sysconfig) if sysconfig in names else ""
            if not re.search(r"-p[ \t]*%d\b" % port, text or ""):
                problems.append("port %d is not set in the image (sshd would listen "
                                "on 22)" % port)
        return problems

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
            desc="dedicated unlock keys", rollback=False)

    DEFAULT_BOOT_NETWORK = "dhcp"  # initramfs-tools without ip=

    def key_sources(self):
        # the hook takes authorized_keys or, without it, joins the id_*.pub files
        d = self._conf_dir()
        return [(os.path.join(d, name), "dedicated")
                for name in ("authorized_keys", "id_dsa.pub", "id_rsa.pub",
                             "id_ecdsa.pub", "id_ed25519.pub")]

    def ensure_host_key(self):
        # dropbear-initramfs generates and manages its own host keys, separate
        # from the system's. Nothing to do; they never touch the system keys.
        return ("dropbear-initramfs manages its own host keys under %s; the "
                "system host keys are not involved" % self._conf_dir())

    def uses_dedicated_host_key(self):
        return True  # inherent to dropbear-initramfs

    def host_public_keys(self):
        out = []
        d = self._conf_dir()
        for ktype in ("ed25519", "ecdsa", "rsa"):
            path = os.path.join(d, "dropbear_%s_host_key" % ktype)
            if path_state(path) == "missing":
                continue
            # "dropbearkey -y" prints the public key in OpenSSH format. The
            # fingerprint is computed from that line, not taken from the
            # tool: older versions print an MD5 one, which an OpenSSH client
            # never shows.
            rc, so, _ = self.runner.read(["dropbearkey", "-y", "-f", path])
            line = None
            if rc == 0:
                for candidate in so.splitlines():
                    if key_ident(candidate):
                        line = candidate.strip()
                        break
            out.append(("initramfs host key", line,
                        None if line else "cannot read %s (needs root)" % path))
        if not out:
            out.append(("initramfs host key", None,
                        "generated when dropbear-initramfs is installed"))
        return out

    def _conf_file(self):
        """The file the dropbear hook copies into the image: `dropbear.conf`
        in the current layout, `config` in the old one (Debian 11, Ubuntu
        20.04 and older). Options written to the other name are ignored."""
        d = self._conf_dir()
        return os.path.join(d, "config" if d == self.OLD_DIR else "dropbear.conf")

    def configure_ssh(self, port):
        """Dropbear options: -I idle timeout, -j/-k no port forwarding, -p
        port, -s no password logins. The file is a conffile of the package
        with other settings in it (IFDOWN, the shutdown timeout), so only
        this one variable is changed."""
        d = self._conf_dir()
        self.runner.ensure_dir(d, mode=0o755)
        conf = self._conf_file()
        state, text = read_state(conf)
        if state != "ok":
            text = "# Options for dropbear inside the initramfs (%s).\n" % PROG
        body = set_shell_var(text, "DROPBEAR_OPTIONS",
                             'DROPBEAR_OPTIONS="-I 600 -j -k -p %d -s"' % port)
        return self.runner.write_file(conf, body, mode=0o644, desc="dropbear options")

    def configure_boot_network(self, ip_param):
        """ip= on the kernel command line, through a grub.d drop-in (sourced
        by grub-mkconfig on Debian and Ubuntu), then a new grub.cfg."""
        dropin = ('# Managed by %s %s\n'
                  'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX %s"\n'
                  % (PROG, VERSION, ip_param))
        self.runner.write_file(self.GRUB_DROPIN, dropin, mode=0o644,
                               desc="kernel ip= drop-in")
        return self._update_grub()

    def configure_network(self, ip_param, port):
        self.configure_ssh(port)
        if ip_param:
            self.configure_boot_network(ip_param)
        return True

    def apply_install(self, keys, ip_param, port):
        """Packages first: which directory and file names apply is only known
        once dropbear-initramfs is installed. It never uses the system's keys,
        so nothing is exposed in between. ip= goes on the kernel command line
        last, after the images have passed the check: a failed install must
        not leave a changed boot command line behind."""
        step = self.reporter.step
        step("Packages")
        self.install_missing_packages()
        step("Unlock keys")
        self.write_keys_step(keys)
        step("Initramfs host key")
        self.reporter.ok(self.ensure_host_key())
        step("SSH settings")
        self.configure_ssh(port)
        step("Rebuild and verify the initramfs")
        results = self.rebuild_and_verify()
        broken = results is not None and (not results or any(p for _k, _i, p in results))
        if ip_param is not None and not broken:
            step("Boot network")
            self.configure_boot_network(ip_param)
        return results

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

    def after_install_notes(self):
        if not self.configured_cmdline():
            return []
        return ["ip= is now on the kernel command line. Where cloud-init configures "
                "the network it may take that for the running system as well: look "
                "at the network after the first reboot."]

    def rebuild_initramfs(self):
        # update-initramfs replaces each image only after the new one was
        # written completely, so a failed build keeps the old image.
        output = self.runner.run(["update-initramfs", "-u", "-k", "all"],
                                 desc="rebuild initramfs (update-initramfs)")
        # The dropbear hook only warns ("SSH login to initramfs won't
        # work!") and still exits 0; for this tool that is a failure.
        warnings = [line.strip() for line in output.splitlines()
                    if "dropbear" in line.lower() and "WARNING" in line]
        if warnings:
            raise OpError("update-initramfs reported: %s" % "; ".join(warnings))
        return output

    def verify_image_clean(self, image):
        # -l: the long listing is the format parse_cpio_listing() reads;
        # without it lsinitramfs prints bare names.
        names = self._list_image(["lsinitramfs", "-l", image], image)
        left = []
        if any(re.search(r"(^|/)s?bin/dropbear$", n) for n in names):
            left.append("dropbear is still in the image")
        return left

    def apply_uninstall(self, purge_keys):
        step = self.reporter.step
        step("Boot network")
        if self.runner.remove_file(self.GRUB_DROPIN):
            self._update_grub()
        else:
            self.reporter.ok("no ip= drop-in of this tool is present")
        step("Package")
        # Only dropbear-initramfs goes. cryptsetup-initramfs stays: it is what
        # asks for the passphrase at the console.
        if self.package_installed("dropbear-initramfs"):
            self.runner.run(["apt-get", "-y", "remove", "dropbear-initramfs"],
                            desc="remove dropbear-initramfs",
                            env={"DEBIAN_FRONTEND": "noninteractive"})
        else:
            self.reporter.ok("dropbear-initramfs is not installed")
        if purge_keys:
            step("Keys")
            if not self.runner.remove_file(os.path.join(self._conf_dir(), "authorized_keys")):
                self.reporter.ok("no unlock key file is present")
        step("Rebuild the initramfs without the SSH server")
        self.runner.run(["update-initramfs", "-u", "-k", "all"],
                        desc="rebuild initramfs (update-initramfs)")
        if not self.runner.apply:
            return None
        return [(kver, image, self.verify_image_clean(image))
                for kver, image in self.images()]

    def _unlock_key_bytes(self):
        """The size of what the hook writes as authorized_keys into the image:
        the dedicated file or, without one, the id_*.pub files it joins."""
        d = self._conf_dir()
        try:
            return os.path.getsize(os.path.join(d, "authorized_keys"))
        except OSError:
            pass
        sizes = []
        for ktype in ("dsa", "rsa", "ecdsa", "ed25519"):
            try:
                sizes.append(os.path.getsize(os.path.join(d, "id_%s.pub" % ktype)))
            except OSError:
                pass
        return sum(sizes) if sizes else None

    def verify_image(self, image):
        names = self._list_image(["lsinitramfs", "-l", image], image)
        problems = []

        if not any(re.search(r"(^|/)s?bin/dropbear$", n) for n in names):
            problems.append("dropbear is not in the image")
        if not any(re.search(r"(^|/)bin/cryptroot-unlock$", n) for n in names):
            problems.append("cryptroot-unlock is not in the image (cryptsetup-initramfs "
                            "is missing, or /etc/crypttab has no device to unlock at boot)")
        if not any(re.search(r"(^|/)etc/dropbear/dropbear_\w+_host_key$", n) for n in names):
            problems.append("no dropbear host key in the image")

        # Keys. initramfs-tools cannot print one file of an image, so the
        # comparison is by size: the hook writes the key file with cat.
        inside = [n for n in names if re.search(r"(^|/)root[^/]*/\.ssh/authorized_keys$", n)]
        expected = self._unlock_key_bytes()
        if not inside or names[inside[0]] == 0:
            problems.append("no authorized_keys in the image")
        elif expected is None:
            problems.append("the image has unlock keys but %s has none" % self._conf_dir())
        elif names[inside[0]] != expected:
            problems.append("the keys in the image are not the keys of %s (the size "
                            "differs)" % self._conf_dir())

        # Options, the port among them: copied with cp -p under the same name.
        conf = self._conf_file()
        try:
            conf_size = os.path.getsize(conf)
        except OSError:
            conf_size = None
        if conf_size is not None and names.get("etc/dropbear/" + os.path.basename(conf)) != conf_size:
            problems.append("the dropbear options in the image are not those of %s" % conf)

        # An image older than the configuration cannot contain it.
        try:
            built = os.path.getmtime(image)
        except OSError:
            built = None
        for path in (os.path.join(self._conf_dir(), "authorized_keys"), conf):
            try:
                if built is not None and os.path.getmtime(path) > built:
                    problems.append("%s was changed after the image was built" % path)
            except OSError:
                pass
        return problems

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
def _audit_keys(backend, add):
    """Which file does the initramfs really take its keys from, and what is
    in it? The files are tried in the order the SSH package reads them. A
    file that cannot be read (no root) is reported as unknown, never as
    absent: the answer to "who can unlock this machine" must not be a guess."""
    sources = backend.key_sources()
    used = None
    for path, kind in sources:
        state, text = read_state(path)
        if state == "denied":
            add("authkeys", Severity.INFO, "Unlock keys not inspected",
                "%s cannot be read without root" % path, "re-run as root")
            return
        if state == "ok":
            used = (path, kind, text)
            break
    if used is None:
        add("authkeys", Severity.WARN, "No unlock key configured",
            "none of these exists: %s" % ", ".join(p for p, _k in sources),
            "run: %s install --pubkey '<ssh-ed25519 ...>' ..." % PROG)
        return
    path, kind, text = used
    if kind == "root-main":
        add("authkeys", Severity.HIGH,
            "The initramfs takes root's own authorized_keys",
            "%s is used because there is no dedicated unlock key file: everyone who "
            "may log in as root on the running system can also unlock it, and a key "
            "meant only for unlocking would grant root on the running system" % path,
            "run: %s install --pubkey '<ssh-ed25519 ...>' ... (writes a dedicated "
            "key file)" % PROG)
        return
    keys, key_errors = parse_pubkeys(text)
    if not keys:
        add("authkeys", Severity.HIGH, "Unlock key file has no valid key",
            "%s does not contain a usable SSH public key" % path)
        return
    if key_errors:
        add("authkeys", Severity.WARN,
            "Unlock key file has %d unusable line(s)" % len(key_errors),
            "\n".join("%s: %s" % (path, msg) for msg in key_errors))
    blocked = [key_label(k) for k in keys if key_forbids_pty(k)]
    if blocked:
        add("authkeys", Severity.WARN, "Some keys cannot be used to unlock",
            "their options forbid a terminal, which the unlock prompt needs: %s"
            % ", ".join(blocked))
    mode = file_mode(path)
    if mode is not None and mode & 0o077:
        add("authkeys", Severity.WARN, "Unlock key file is group/world accessible",
            "%s mode is %s" % (path, oct(mode)), "chmod 600 %s" % path)
    else:
        add("authkeys", Severity.OK, "Dedicated unlock keys present (%d)" % len(keys),
            "%s: %s" % (path, ", ".join(key_label(k) for k in keys)))


def _audit_host_key(backend, add):
    if backend.uses_dedicated_host_key():
        add("hostkey", Severity.OK, "Initramfs uses a dedicated host key",
            "the system's private host keys are not placed in /boot")
    else:
        add("hostkey", Severity.WARN, "Initramfs uses the system's SSH host keys",
            "their private halves are copied into the initramfs under /boot, "
            "which is not encrypted",
            "run: %s install ... (generates a dedicated key)" % PROG)
    for _label, line, note in backend.host_public_keys():
        fingerprint = sha256_fingerprint(line) if line else None
        if fingerprint:
            add("fingerprint", Severity.INFO, "Host key the initramfs presents",
                "%s (%s)" % (fingerprint, key_ident(line)[0]),
                "pin it on the client; never connect with StrictHostKeyChecking=no")
        else:
            add("fingerprint", Severity.INFO, "Host key the initramfs presents",
                note or "unreadable")


def _audit_network(backend, add):
    configured = backend.configured_cmdline()
    # whole parameters only: "ip=" as a substring also matches rd.iscsi.ip=...
    live = [t for t in (_read_text("/proc/cmdline") or "").split() if t.startswith("ip=")]
    if configured:
        add("network", Severity.OK, "Boot networking configured", configured)
    elif live:
        add("network", Severity.INFO, "ip= is set on the kernel command line",
            "%s (not managed by this tool)" % " ".join(live))
    elif backend.DEFAULT_BOOT_NETWORK == "dhcp":
        add("network", Severity.INFO, "No ip= configured",
            "the initramfs will try DHCP on every interface")
    else:
        add("network", Severity.WARN, "No boot-time network configuration",
            "nothing brings the network up in the initramfs, so it cannot be reached",
            "run: %s install --ip <addr/prefix> --interface <if> [--gateway <gw>] "
            "(or --dhcp)" % PROG)
    port = backend.configured_port()
    if port is None:
        add("port", Severity.INFO, "SSH port in the initramfs: 22 (none configured)",
            "the system's own sshd usually answers on 22 with another host key")
    else:
        add("port", Severity.INFO, "SSH port in the initramfs: %d" % port)


def _audit_images(backend, add):
    """Every bootable kernel is checked, not only the running one: the boot
    loader may start another (a newer kernel after an update). Each image is
    compared with the configuration by content, so one built before the last
    change is caught too."""
    try:
        results = backend.verify_images()
    except OpError as exc:
        add("initramfs", Severity.INFO, "Initramfs images not inspected", str(exc))
        return
    default = backend.default_kernel()

    def named(kver):
        return kver + (" (boots by default)" if kver == default else "")
    good = [named(kver) for kver, _image, problems in results if not problems]
    if good:
        add("initramfs", Severity.OK,
            "Initramfs holds a complete unlock setup (%d image(s))" % len(good),
            "\n".join(good))
    for kver, image, problems in results:
        if problems:
            add("initramfs", Severity.HIGH,
                "A remote unlock would fail with kernel %s" % named(kver),
                "\n".join([image] + problems),
                "run: %s install ... (it rebuilds and checks every image)" % PROG)
    if not results:
        add("initramfs", Severity.WARN, "No initramfs image found",
            "nothing to check under /boot")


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

    # Everything below describes an installed setup. Without the packages
    # there is nothing in the initramfs to describe, and "what would happen
    # if" is the job of a dry-run install.
    if missing:
        add("setup", Severity.INFO, "Remote unlock is not installed",
            "keys, host key, network settings and images are not checked")
    else:
        _audit_keys(backend, add)
        _audit_host_key(backend, add)
        _audit_network(backend, add)
        _audit_images(backend, add)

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


def _undo_settings(runner, reporter):
    """After a failed install: take back the settings this run wrote, so that
    nothing half-configured influences the next initramfs build. The unlock
    keys and the host key stay; on their own they change nothing, and with
    them in place the SSH package can never fall back to the system's keys."""
    undone = runner.rollback()
    if undone:
        reporter.warn("rolled back the settings written by this run: %s"
                      % ", ".join(undone))
    reporter.err("the install did not complete; remote unlock is NOT set up")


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

    backend.skip_space_check = bool(getattr(args, "skip_space_check", False))
    if ip_param is not None:
        reporter.out("  network: %s" % ip_param)
    try:
        # The order of the steps differs per backend; see apply_install().
        results = backend.apply_install(keys, ip_param, args.port)
    except KeyboardInterrupt:
        _undo_settings(runner, reporter)
        raise
    except (OpError, OSError) as exc:
        # OSError too: a full disk or a read-only /etc must end in a message
        # and a clean state, not in a traceback half way through.
        reporter.err(str(exc))
        _undo_settings(runner, reporter)
        return 1

    # A build that exits 0 proves nothing: dracut ignores a module that
    # failed to install, and the dropbear hook only warns. The run succeeds
    # only if every image really holds what a remote unlock needs.
    if results is None:
        reporter.dry("check every image for the SSH server, the keys, the host "
                     "key and the settings")
    else:
        failed = not results
        if not results:
            reporter.err("no initramfs image was found to verify")
        for _kver, image, problems in results:
            if problems:
                failed = True
                reporter.err("%s: %s" % (image, "; ".join(problems)))
            else:
                reporter.ok("%s holds a complete unlock setup" % image)
        if failed:
            reporter.err("the initramfs does not match the configuration: a remote "
                         "unlock would not work after a reboot. Fix the cause shown "
                         "above and run install again.")
            return 1

    reporter.section("Initramfs host key (pin it on the client now)")
    for label, line, note in backend.host_public_keys():
        fingerprint = sha256_fingerprint(line) if line else None
        if fingerprint:
            ktype, blob = key_ident(line)
            host = "<server-ip>" if args.port == 22 else "[<server-ip>]:%d" % args.port
            reporter.out("  fingerprint : %s (%s)" % (fingerprint, ktype))
            reporter.out("  known_hosts : %s %s %s" % (host, ktype, blob))
        else:
            reporter.out("  %s: %s" % (label, note or "unreadable"))

    reporter.section("Next steps")
    reporter.out(backend.connect_hint(args.port))
    if runner.apply:
        for note in backend.after_install_notes():
            reporter.out("")
            reporter.out(note)
    if not runner.apply:
        reporter.out("")
        reporter.out("This was a dry run. Re-run with --apply (as root) to make "
                     "changes, and test in a VM/snapshot before a remote reboot.")
    return 0


# --------------------------------------------------------------------------- #
# uninstall
# --------------------------------------------------------------------------- #
def run_uninstall(backend, runner, reporter, os_info, args):
    reporter.section("Uninstall plan: remove remote LUKS unlock over SSH")
    reporter.out("  system : %s" % os_info.pretty)
    reporter.out("  backend: %s" % backend.pretty)
    reporter.out("  mode   : %s" % ("APPLY (writing changes)" if runner.apply
                                    else "dry-run (no changes; pass --apply)"))
    purge_keys = bool(getattr(args, "purge_keys", False))
    reporter.out("  keys   : %s" % ("removed (--purge-keys)" if purge_keys
                                    else "kept (pass --purge-keys to remove them)"))
    if runner.apply and not is_root():
        reporter.err("--apply needs root privileges. Re-run with sudo.")
        return 1
    backend.skip_space_check = bool(getattr(args, "skip_space_check", False))
    try:
        results = backend.apply_uninstall(purge_keys)
    except (OpError, OSError) as exc:
        reporter.err(str(exc))
        reporter.err("the uninstall did not complete; run `%s audit` to see what "
                     "is left" % PROG)
        return 1
    if results is None:
        reporter.dry("check that no image contains the SSH server any more")
        reporter.out("")
        reporter.out("This was a dry run. Re-run with --apply (as root) to make changes.")
        return 0
    failed = False
    for _kver, image, left in results:
        if left:
            failed = True
            reporter.err("%s: %s" % (image, "; ".join(left)))
        else:
            reporter.ok("%s no longer contains the SSH setup" % image)
    if failed:
        reporter.err("the SSH setup is still in an initramfs image")
        return 1
    reporter.out("")
    reporter.out("Remote unlock is removed. From the next boot the passphrase is "
                 "asked at the console only.")
    return 0


# --------------------------------------------------------------------------- #
# show
# --------------------------------------------------------------------------- #
def run_show(backend, runner, reporter, os_info):
    reporter.section("Status")
    reporter.out("  system      : %s" % os_info.pretty)
    reporter.out("  backend     : %s" % backend.pretty)
    blockers = backend.blockers(None)
    reporter.out("  supported   : %s" % ("yes" if not blockers else "no"))
    for msg in blockers:
        reporter.out("                %s" % msg)
    luks, detail = detect_luks(runner)
    reporter.out("  luks        : %s (%s)" % ("yes" if luks else "no", detail))
    missing = backend.missing_packages()
    reporter.out("  packages    : %s"
                 % ("all installed" if not missing else "missing " + ", ".join(missing)))
    reporter.out("  unlock keys : %s" % backend.authorized_keys_path())
    reporter.out("  network     : %s" % (backend.configured_cmdline() or "ip= not managed here"))
    port = backend.configured_port()
    reporter.out("  ssh port    : %s" % (port if port is not None else "22 (none configured)"))
    default = backend.default_kernel()
    for kver, image in backend.images():
        reporter.out("  image       : %s%s" % (image, "  (boots by default)"
                                               if kver == default else ""))
    reporter.section("Host key the initramfs presents")
    for label, text in backend.host_key_fingerprints():
        reporter.out("  %s: %s" % (label, text))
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
        description="Set up, check and remove remote LUKS unlocking over SSH in "
                    "the initramfs (RHEL and Debian families).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="exit status:\n"
               "  audit      0 nothing to do, 1 warnings, 2 a remote unlock would fail\n"
               "  install    0 done (or dry run), 1 refused or failed (settings rolled back)\n"
               "  uninstall  0 done (or dry run), 1 failed\n"
               "  any        3 unsupported distribution\n\n"
               "install and uninstall change nothing unless --apply is given. "
               "install --apply has not\nyet been run on a real system: try it in "
               "a virtual machine or on a snapshot first.")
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
    pi.add_argument("--skip-space-check", action="store_true",
                    help="rebuild the initramfs even if free space looks too small")

    pu = sub.add_parser("uninstall", parents=[common],
                        help="remove the setup again (dry-run by default)")
    pu.add_argument("--apply", action="store_true",
                    help="actually make changes (otherwise dry-run)")
    pu.add_argument("--purge-keys", action="store_true",
                    help="also delete the unlock keys and the dedicated host key")
    pu.add_argument("--skip-space-check", action="store_true",
                    help="rebuild the initramfs even if free space looks too small")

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
    if args.command == "uninstall":
        return run_uninstall(backend, runner, reporter, os_info, args)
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
