<div align="center">

<h1> dracut-ssh </h1>

<sub>Remote LUKS unlock over SSH in the initramfs. One Python file, <code>luks_ssh_unlock.py</code>, sets it up, checks it and removes it again on the RHEL and Debian families. No dependencies, a dry run by default, and no initramfs image is replaced before the new one has been verified.</sub>

<kbd>🔐 LUKS</kbd> <kbd>🖧 SSH in initramfs</kbd> <kbd>🧪 Dry run</kbd> <kbd>🔎 Audit</kbd> <kbd>♻️ Rollback</kbd> <kbd>🐧 RHEL + Debian</kbd>

![GitHub Stars](https://img.shields.io/github/stars/cyberanchor/dracut-ssh?color=green&style=social)
![GitHub Forks](https://img.shields.io/github/forks/cyberanchor/dracut-ssh?color=green&style=social)
![GitHub Issues](https://img.shields.io/github/issues/cyberanchor/dracut-ssh?color=green&style=flat-square)
![GitHub Pull Requests](https://img.shields.io/github/issues-pr/cyberanchor/dracut-ssh?color=green&style=flat-square)
![GitHub Contributors](https://img.shields.io/github/contributors/cyberanchor/dracut-ssh?color=green&style=flat-square)

[![Python](https://img.shields.io/badge/Python-3.6+-3776AB?logo=python&logoColor=white&style=flat-square)](https://www.python.org/)
![Standard library only](https://img.shields.io/badge/dependencies-none-success?style=flat-square)
![RHEL family](https://img.shields.io/badge/RHEL_family-dracut--sshd-EE0000?logo=redhat&logoColor=white&style=flat-square)
![Debian family](https://img.shields.io/badge/Debian_family-dropbear--initramfs-A81D33?logo=debian&logoColor=white&style=flat-square)
[![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey?style=flat-square)](LICENSE)
[![Donate: XMR](https://img.shields.io/badge/donate-XMR-FF6600?logo=monero&logoColor=white&style=flat-square)](#donate)

</div>

> **What it is for:** a server with an encrypted root volume stops at boot and waits for the LUKS passphrase. With a small SSH server inside the initramfs you can connect over the network and type it, instead of standing at the console.

> **Status:** beta (0.9.0). The logic is covered by 136 offline tests and everything that only reads has been run on AlmaLinux 9.8. `install --apply` has **not** been run on a real machine yet. Try it in a virtual machine or on a snapshot before you rely on it for a machine you cannot reach at the console.

## Quick start

```bash
# 1. what is there now (read-only)
sudo ./luks_ssh_unlock.py audit

# 2. the plan; nothing is changed
sudo ./luks_ssh_unlock.py install \
    --pubkey "ssh-ed25519 AAAA... you@laptop" \
    --ip 203.0.113.10/24 --gateway 203.0.113.1 --interface eth0

# 3. the same command with --apply does it
sudo ./luks_ssh_unlock.py install ... --apply
```

`install` ends by printing the host key fingerprint of the initramfs and the `known_hosts` line for it. Pin it on your client then, not at three in the morning.

After the next reboot:

```bash
ssh -p 2222 root@203.0.113.10
systemd-tty-ask-password-agent     # RHEL family (arrow-up recalls it)
cryptroot-unlock                   # Debian family
```

## Supported systems

| Family | Mechanism | Needs |
|---|---|---|
| RHEL, AlmaLinux, Rocky, CentOS Stream, Oracle Linux, Fedora | `dracut` + `dracut-sshd` (OpenSSH in the initramfs) | EPEL, except on Fedora |
| Debian, Ubuntu, Mint and other derivatives that build the initramfs with `initramfs-tools` | `dropbear-initramfs` + `cryptsetup-initramfs` (Dropbear in the initramfs) | GRUB, if `ip=` is to be managed |

Each family is handled with its own packaged mechanism. A system that does not fit is **refused before the first change**, with the reason:

- Debian or Ubuntu that builds the initramfs with dracut (new Ubuntu desktop installs since 25.10). `dropbear-initramfs` depends on `initramfs-tools`, which conflicts with dracut, and there is no packaged SSH module for dracut in those archives.
- ostree/bootc systems and layouts without `/boot/initramfs-<kernel>.img` (unified kernel images).
- A Debian-family system without GRUB (systemd-boot with kernelstub, Raspberry Pi firmware), when `ip=` is to be managed. Put `ip=` on the kernel command line yourself and use `--no-network`.
- A RHEL-family system whose initramfs network is run by systemd-networkd, wicked or connman, when `ip=` is to be managed. Set `ip=` with `grubby` and use `--no-network`.

## Commands

| Command | What it does |
|---|---|
| `audit [--json]` | Read-only report on an existing setup. |
| `install` | Sets it up. A dry run unless `--apply` is given. |
| `uninstall [--purge-keys]` | Removes it again. A dry run unless `--apply` is given. |
| `show` | Detection, paths, the images and the host key fingerprint. |

### install options

| Option | Meaning |
|---|---|
| `--apply` | Make the changes. Without it only the plan is printed. |
| `--pubkey KEY` | A public key that may unlock. Repeatable. |
| `--authorized-keys FILE` | A file of public keys, one per line. Repeatable. |
| `--ip ADDR/PREFIX` | Static IPv4 address in the initramfs. Needs `--interface`. |
| `--gateway ADDR` | Default gateway for `--ip`. |
| `--interface IF` | Network interface, for example `eth0`. |
| `--dhcp` | Use DHCP in the initramfs. |
| `--no-network` | Leave boot networking alone; `ip=` is configured elsewhere. |
| `--port N` | SSH port in the initramfs, 2222 by default. |
| `--force` | Proceed although no LUKS volume was found. |
| `--skip-space-check` | Rebuild although the free space looks too small. |

One of `--ip`, `--dhcp` or `--no-network` is required: an initramfs without a network cannot be reached, so leaving it out has to be a decision. The key file holds exactly the keys you pass; keys it loses are named before they go.

### Exit status

| Command | 0 | 1 | 2 |
|---|---|---|---|
| `audit` | nothing to do | warnings | a remote unlock would fail |
| `install` | done, or dry run | refused or failed; settings rolled back | |
| `uninstall` | done, or dry run | failed | |

Any command returns 3 on a distribution it does not support.

## What install changes

**RHEL family**, in this order:

1. The unlock keys go to `/etc/dracut-sshd/authorized_keys` (or to `/root/.ssh/dracut_authorized_keys` where that file exists, because dracut-sshd reads it first).
2. A dedicated host key is generated as `/etc/ssh/dracut_ssh_host_ed25519_key` (ECDSA in FIPS mode).
3. `dracut-sshd` is installed. Only now: it adds itself to every image from the moment it is installed and would otherwise take root's keys and the system's host keys.
4. `/etc/sysconfig/dracut-sshd` gets the port, `/etc/dracut.conf.d/60-luks-ssh-unlock.conf` the network module and, if managed here, `rd.neednet=1 ip=...`. The snippet does nothing when dracut-sshd is not installed, so a leftover copy cannot break a kernel update.
5. For every kernel a new image is built next to the old one, checked, and swapped in. The image it replaces is kept as `<image>.luks-ssh-unlock.bak`.

**Debian family**, in this order:

1. `dropbear-initramfs` and `cryptsetup-initramfs` are installed with `apt-get --no-remove`, so apt can never answer by removing something.
2. The unlock keys go to `/etc/dropbear/initramfs/authorized_keys` (`/etc/dropbear-initramfs/` on Debian 11 and Ubuntu 20.04).
3. `DROPBEAR_OPTIONS` is set in `dropbear.conf` (`config` in the old layout). The rest of that file is kept.
4. `update-initramfs -u -k all`, then every image is checked.
5. Last, and only if the images passed: `ip=` goes to `/etc/default/grub.d/99-luks-ssh-unlock.cfg` and `grub.cfg` is regenerated.

## Safety

- **Nothing without `--apply`.** A dry run prints every file and command.
- **Checked input.** Addresses, gateway, interface and port are validated before anything is written. The files involved are sourced by a shell as root; a typo would otherwise show only after a reboot, as a machine that cannot be reached.
- **No image is overwritten in place** on the RHEL family. `dracut --regenerate-all` copies over the existing image and deletes it when the copy fails; here the old image stays until the new one has passed the check, and free space on `/boot` and in dracut's staging directory is checked first.
- **Verified by content, for every kernel.** The image must contain the SSH server, exactly the keys of the key file, the dedicated host key (compared by public key) and the settings. A build that exits 0 is not taken as proof.
- **A failed install is rolled back.** Settings written by the run are restored or removed. The unlock keys and the host key stay: they change nothing on their own.
- **Dedicated keys.** Root's `authorized_keys` is never used, and the system's private host keys stay out of the unencrypted `/boot`.
- **Host key checking stays on.** No `StrictHostKeyChecking=no` anywhere; the fingerprint to pin is printed.
- **Files are backed up before they change** (`<file>.bak-<time>`) and left alone when they would not.

## Audit

`audit` reports, for an installed setup: whether the system can be handled at all, LUKS volumes, packages, which key file the initramfs really reads and what is in it, the host key and its fingerprint, the boot network and the port, and for **every bootable kernel** whether its image would allow a remote unlock. The kernel that boots by default is marked.

Without root it says what it could not read instead of guessing. `--json` prints the findings for other programs.

## Uninstall

```bash
sudo ./luks_ssh_unlock.py uninstall            # the plan
sudo ./luks_ssh_unlock.py uninstall --apply
```

Removes the SSH package (never `cryptsetup-initramfs`, which asks for the passphrase at the console), the settings and the `ip=` drop-in, rebuilds every image and checks that the SSH server is gone from it. `--purge-keys` also deletes the dedicated unlock keys and the dedicated host key.

## Limits and things to know

- Static addresses are IPv4 only. For IPv6 use `--dhcp`, or `--no-network` and your own `ip=`.
- The key file is replaced as a whole on every install.
- Port 22 works, but the system's own sshd answers there with another host key and your client will complain. Keep another port.
- The network settings of the initramfs can carry over into the running system: NetworkManager may keep the connection on the RHEL family, and cloud-init can read `ip=` from the kernel command line on the Debian family. Use the address the system has anyway and look at the network after the first reboot.
- On the Debian family the image check compares the key file and the options by size and build time, because `lsinitramfs` cannot print a file. On the RHEL family it compares the content.
- Not yet tried on real hardware: a `/32` address with an off-link gateway on the Debian family, FIPS mode, and the listing format of `lsinitramfs` on Ubuntu releases after 24.04. A mismatch there makes `install` fail, not pass.

## Tests

```bash
python3 tests/test_logic.py
```

136 tests, no root and no network. Backends are driven through both families with simulated system state; the code that touches files (atomic writes, backups, rollback, the build-aside-and-swap of images) runs on real files in temporary directories; image checks run on listings in the format the real tools print.

What was checked against the real thing: dracut 057 on AlmaLinux 9.8 (its source, `lsinitrd` on a real image, the generated snippet sourced by dracut itself, `nm-initrd-generator` on the generated `ip=` values), `dracut-sshd` 0.7.1 from EPEL 9, and the `dropbear-initramfs` packages of Debian 11, 12, 13 and Ubuntu 24.04 to 26.x.

What no test here can show: that a machine boots and accepts the unlock. That needs a throwaway virtual machine.

## Project layout

```
luks_ssh_unlock.py     the tool
tests/test_logic.py    the tests
```

## Donate

Support this project with Monero (XMR):

```
4BEb8AUfSwQbGaHSVnBn2sMkFsYvrA6Eq4UyEf3JtcEZJd9eSm96YiZZwMWunKq6fUZSuAomwY4P835ybppBxi3NRY2ncMY
```

## Contributors

<a href="https://github.com/cyberanchor/dracut-ssh/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=cyberanchor/dracut-ssh" />
</a>

## License

[MIT](LICENSE)
