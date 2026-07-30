#!/usr/bin/env python3
# PROTOTYPE — built with the assistance of a coding assistant (Claude).
# This file should not be considered as independent work by the student.
#
# Merges every role's spooled log records into the real log files, with
# timestamps offset relative to *this boot* rather than image build time.
#
# Roles that want to plant log history (log-noise, incident-artifacts, or any
# future one) do not write log files directly — they drop a manifest and TSV
# record files under /var/lib/lab-log-spool/records/ instead, and this script
# (run once at first boot by lab-log-render.service) does the actual
# rendering. That is what keeps "N days ago" true no matter how long the AMI
# sits before a student deploys it, and what lets two roles targeting the same
# log file (log-noise and incident-artifacts both write to auth.log) merge
# into one correctly time-ordered file instead of one being appended after
# the other regardless of which timestamps are actually earlier.
#
# Record format (tab-separated, one per line):
#   <seconds before now> <TAB> <strftime format> <TAB> <line, with __TIMESTAMP__
#   marking where the formatted stamp goes>
#
# .meta files are one field per line (dest, owner, group, mode) instead of
# tab-separated, purely so the Ansible tasks that write them stay free of
# literal tabs in YAML string content — ansible-lint's no-tabs rule flags
# those, and a plain multi-line YAML string is easier to get right than one
# with an escape sequence in it.
import glob
import grp
import os
import pwd
import time

SPOOL_ROOT = "/var/lib/lab-log-spool/records"


def render_one(slug, meta_path, now):
    with open(meta_path) as f:
        dest, owner, group, mode = f.read().split()

    records = []
    for tsv_path in glob.glob(os.path.join(SPOOL_ROOT, slug, "*.tsv")):
        with open(tsv_path) as f:
            for line in f:
                line = line.rstrip("\n")
                if not line:
                    continue
                offset_s, fmt, template = line.split("\t", 2)
                event_epoch = now - int(offset_s)
                stamp = time.strftime(fmt, time.localtime(event_epoch))
                records.append((event_epoch, template.replace("__TIMESTAMP__", stamp)))

    records.sort(key=lambda pair: pair[0])

    os.makedirs(os.path.dirname(dest), exist_ok=True)
    with open(dest, "w") as f:
        for _, line in records:
            f.write(line + "\n")

    os.chown(dest, pwd.getpwnam(owner).pw_uid, grp.getgrnam(group).gr_gid)
    os.chmod(dest, int(mode, 8))


def main():
    if not os.path.isdir(SPOOL_ROOT):
        return
    now = int(time.time())
    for meta_path in glob.glob(os.path.join(SPOOL_ROOT, "*.meta")):
        slug = os.path.basename(meta_path)[: -len(".meta")]
        render_one(slug, meta_path, now)


if __name__ == "__main__":
    main()
