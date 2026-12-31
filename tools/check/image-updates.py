#!/usr/bin/env python3
"""Check that an installed Debian image has every update of its snapshot.

    python3 tools/check/image-updates.py IMAGE POLICY

Starts a temporary VM of IMAGE with the policy file POLICY, which must allow
host_exec. Reads the archives and the packages that the image records, downloads
the package lists of these archives and compares each version. Then it stops the
VM and measures the time, three times in all. The VMs are forgotten when they
stop. Needs a network connection for the package lists.

It fails when one of the three suites (main, updates, security) is missing, when
a package is older than the newest version in them, or when a VM is turned off
because it did not stop by itself.
"""
import json
import lzma
import re
import secrets
import subprocess
import sys
import time
import urllib.request


def fail(message):
    sys.exit(f"Error: {message}")


def scuro(*args):
    done = subprocess.run(["scuro", *args], stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace")
    if done.returncode:
        fail(f"scuro {args[0]} ended with {done.returncode}: {(done.stderr or done.stdout).strip()}")
    return done.stdout


def paragraphs(text):
    """The name and version in each paragraph of a package list."""
    for block in text.split("\n\n"):
        fields = dict(re.findall(r"^(Package|Version): (.*)$", block, re.M))
        if len(fields) == 2:
            yield fields["Package"], fields["Version"]


def part_key(text):
    """The order of one part of a version, as in the Debian policy: "~" is before the end, letters before the rest."""
    key = []
    for other, digits in re.findall(r"(\D*)(\d*)", text):
        key.append([-1 if c == "~" else ord(c) if c.isalpha() else ord(c) + 256 for c in other] + [0])
        key.append([int(digits or 0)])
    return key


def version_key(version):
    epoch, colon, rest = version.partition(":")
    if not colon:
        epoch, rest = "0", version
    upstream, _, revision = rest.rpartition("-") if "-" in rest else (rest, "", "0")
    return int(epoch), part_key(upstream), part_key(revision)


def download(address):
    request = urllib.request.Request(address, headers={"User-Agent": "image-updates"})
    for left in (2, 1, 0):
        try:
            with urllib.request.urlopen(request, timeout=300) as reply:
                return reply.read()
        except OSError as problem:
            if not left:
                fail(f"cannot download {address}: {problem}")
            time.sleep(5)


def start(image, policy):
    name = "image-check-" + secrets.token_hex(4)
    scuro("create", "-start", "-forget-on-stop", "-from", policy, "-image", image, "-hostname", name, name)
    try:
        scuro("exec", "-check", "-wait", "120", name)
    except SystemExit:
        subprocess.run(["scuro", "stop", name], stdin=subprocess.DEVNULL, capture_output=True)
        raise
    return name


def compare(sources, inventory):
    archives = re.findall(r"^deb (?:\[.*?\] )?(\S+) (\S+)", sources, re.M)
    if not archives:
        fail("the image records no archive")
    release = archives[0][1]
    suites = [suite for _, suite in archives]
    if sorted(suites) != sorted([release, release + "-updates", release + "-security"]):
        fail(f"the image was made from these suites only: {', '.join(suites)}")

    installed = json.loads(inventory)["packages"]
    if not installed:
        fail("the image records no packages")
    machine = next(p["architecture"] for p in installed if p["architecture"] != "all")
    newest = {}
    for url, suite in archives:
        address = f"{url.rstrip('/')}/dists/{suite}/main/binary-{machine}/Packages.xz"
        listed = list(paragraphs(lzma.decompress(download(address)).decode()))
        print(f"    {suite}: {len(listed)} packages in {url}")
        for name, version in listed:
            key = version_key(version)
            if name not in newest or key > newest[name][0]:
                newest[name] = key, version, suite

    late, updates = [], {}
    for p in installed:
        name, version = p["name"], p["version"]
        if name not in newest:
            late.append(f"{name} {version}: in none of the suites")
            continue
        key, latest, suite = newest[name]
        if version_key(version) != key:
            late.append(f"{name} {version}: {suite} has {latest}")
        elif suite != release:
            updates.setdefault(suite, []).append(f"{name} {version}")
    for suite in suites[1:]:
        found = updates.get(suite, [])
        print(f"    {len(found)} installed packages from {suite}")
        for text in found:
            print(f"        {text}")
    if late:
        fail("the image does not have the newest packages:\n    " + "\n    ".join(late))
    print(f"    All {len(installed)} packages have the newest version of the three suites")


def main():
    if len(sys.argv) != 3 or sys.argv[1].startswith("-"):
        sys.exit(__doc__.strip())
    image, policy = sys.argv[1:]
    took = []
    for run in range(3):
        name = start(image, policy)
        try:
            if run == 0:
                sources = scuro("exec", name, "--", "cat", "/etc/apt/sources.list")
                # The build replaces the records of dpkg with this list.
                inventory = scuro("exec", name, "--", "cat", "/usr/lib/scuro/inventory.json")
        finally:
            begin = time.monotonic()
            stopped = scuro("stop", name)
            took.append(time.monotonic() - begin)
        if f"Stopped {name}" not in stopped:
            # Scuro says "Turned off" when the guest did not power off itself.
            fail(f"{name} did not stop cleanly: {stopped.strip()}")
    print("    Stopped the VM cleanly in " + ", ".join(f"{t:.2f}" for t in took) + " seconds")
    compare(sources, inventory)


if __name__ == "__main__":
    main()
