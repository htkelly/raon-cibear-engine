#!/usr/bin/env python3
# PROTOTYPE — built with the assistance of a coding assistant (Claude).
# This file should not be considered as independent work by the student.
#
# CLI entry point for the raon-cibear engine.
# Provides eight subcommands:
#   new-lab      — scaffold a new Lab Repo from lab-generic.yaml
#   build        — build custom lab machine AMIs using Packer + Ansible
#   share-image  — share a built AMI with another AWS account
#   deploy       — provision lab infrastructure on AWS using Terraform
#   status       — print the current state of a deployed lab
#   capture      — capture a student's machine into an AMI and share it for grading
#   grade        — run a lab's grading checks against submitted AMIs
#   destroy      — tear down all AWS resources created by deploy
#
# AWS credentials are picked up from the environment or ~/.aws config.
# Terraform state is stored remotely in an S3 bucket created automatically,
# with one state file per lab name so multiple lab definitions can coexist.

import argparse
import base64
import datetime
import json
import os
import secrets
import shutil
import socket
import string
import subprocess
import sys
import time
import urllib.request

import boto3
import yaml
from botocore.exceptions import BotoCoreError, ClientError
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

TERRAFORM_DIR = os.path.join(os.path.dirname(__file__), "terraform")
LABS_DIR = os.path.join(os.path.dirname(__file__), "labs")
PACKER_DIR = os.path.join(os.path.dirname(__file__), "packer")
# Image manifests (one YAML per buildable image) plus the base-OS catalog.
IMAGES_DIR = os.path.join(os.path.dirname(__file__), "images")
BASE_OS_FILE = os.path.join(IMAGES_DIR, "base-os.yaml")
# EFF's short wordlist #1, vendored verbatim — the source of Lab Password words.
WORDLIST_FILE = os.path.join(os.path.dirname(__file__), "wordlists", "eff_short_wordlist_1.txt")
# Seed Lab Definition and repo scaffold that `cli.py new-lab` copies from.
# See docs/adr/0017.
GENERIC_LAB_FILE = os.path.join(os.path.dirname(__file__), "lab-generic.yaml")
LAB_TEMPLATE_DIR = os.path.join(os.path.dirname(__file__), "lab-template")
# terraform.tfvars.json is written by write_tfvars() and read by Terraform.
# It is deleted by destroy() to avoid stale values on future deploys.
TFVARS_FILE = os.path.join(TERRAFORM_DIR, "terraform.tfvars.json")
# Tracks which lab is currently deployed so status/destroy know which S3 state to load.
CURRENT_LAB_FILE = os.path.join(os.path.dirname(__file__), ".current-lab")
# Written by build, committed, read by deploy: image name -> AMI ID. Lab
# definitions reference images by name so an AMI ID lives in exactly one
# place rather than being copied into every lab that uses it. See ADR 0009.
REGISTRY_FILE = os.path.join(os.path.dirname(__file__), "image-registry.yaml")
# Which accounts each image has been shared with. Deliberately local and
# gitignored: these are student AWS account IDs, and this repo is mirrored
# into the student-facing template repo. See ADR 0010.
SHARING_STATE_FILE = os.path.join(os.path.dirname(__file__), ".image-sharing.json")
# Machine-readable counterpart to the human-readable deploy output, uploaded as
# a CI artifact and read by the deployer app.
SUMMARY_FILE = os.path.join(os.path.dirname(__file__), "deploy-summary.json")
# Same idea for capture: which Captured Images were made and where they went.
CAPTURE_SUMMARY_FILE = os.path.join(os.path.dirname(__file__), "capture-summary.json")
# Regenerated from the manifest's roles list on every build, then handed to
# Packer's ansible provisioner. A build artefact, not source.
GENERATED_PLAYBOOK = os.path.join(PACKER_DIR, "ansible", ".build-playbook.yml")
# Stand-in AMI used when destroy needs the Terraform variable populated but
# does not care what it contains — destroy tears down what is in state.
PLACEHOLDER_AMI = "ami-00000000000000000"


def generate_wireguard_keypair():
    """Generate a fresh X25519 keypair for WireGuard, returned as base64 strings.

    WireGuard uses Curve25519 keys. A new keypair is generated on every deploy
    so VPN credentials are not reused across lab sessions.
    """
    private_key = X25519PrivateKey.generate()
    private_bytes = private_key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    public_bytes = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return base64.b64encode(private_bytes).decode(), base64.b64encode(public_bytes).decode()


def load_password_words():
    """Load the word list generate_lab_password() draws from.

    EFF's short wordlist #1, vendored verbatim in wordlists/ — 1296 words of
    3-5 characters each, designed for exactly this trade-off between entropy
    and being typable by hand. See wordlists/README.md for the citation and
    for why this replaced a hand-rolled list.

    The file keeps EFF's original two-column format (dice roll, tab, word) so
    it stays byte-identical to what EFF publishes; only the word is used here.
    """
    if not os.path.exists(WORDLIST_FILE):
        print(f"Error: word list not found: {WORDLIST_FILE}", file=sys.stderr)
        sys.exit(1)
    words = []
    with open(WORDLIST_FILE) as f:
        for line in f:
            parts = line.strip().split("\t")
            if parts and parts[-1]:
                words.append(parts[-1])
    if not words:
        print(f"Error: word list is empty: {WORDLIST_FILE}", file=sys.stderr)
        sys.exit(1)
    return words


def generate_lab_password():
    """Generate a fresh Lab Password: three words and a two-digit suffix.

    Used as the shared secret across every machine in one Deployment (OS login,
    VNC, RDP, and the Guacamole web login) — a passphrase rather than random hex
    because students type this directly into several browser-rendered login
    prompts, where copy/paste is often unreliable. See docs/adr/0001.

    Three words from EFF's 1296-word list plus two digits is ~37.6 bits. The
    hyphen separators also matter beyond readability: they make the passphrase
    satisfy Windows' default local password-complexity policy, which wants
    characters from three of four categories and would otherwise reject an
    all-lowercase-plus-digits string (see terraform/machine-userdata.ps1.tpl).
    """
    words = load_password_words()
    chosen = [secrets.choice(words) for _ in range(3)]
    suffix = f"{secrets.randbelow(100):02d}"
    return "-".join(chosen) + f"-{suffix}"


# Deployment IDs are used as filename components, and a WireGuard config's
# filename becomes the tunnel's network interface name when imported — Linux
# caps those at 15 characters. Lowercase alphanumerics only, and short enough
# that "lab-<id>.conf" leaves room to spare. Digits and letters that are easy
# to confuse when read back off a screen (0/o, 1/l) are excluded, since a
# student may need to say or type this ID when asking for help.
DEPLOYMENT_ID_ALPHABET = "23456789abcdefghjkmnpqrstuvwxyz"
DEPLOYMENT_ID_LENGTH = 8


def generate_deployment_id():
    """Generate a fresh Deployment ID: a short random code identifying one deploy.

    A lab name says which Lab Definition was deployed; it says nothing about
    which run. This fills that gap, and is generated at the same point and in
    the same way as the Lab Password. See docs/adr/0016.

    Its first use is naming the WireGuard config file, but nothing about it is
    WireGuard-specific — capture also uses it to name a Captured Image after
    the Deployment the image came from.
    """
    return "".join(secrets.choice(DEPLOYMENT_ID_ALPHABET) for _ in range(DEPLOYMENT_ID_LENGTH))


def generate_build_password():
    """Generate the throwaway password Packer authenticates to a Windows build with.

    Unlike the Lab Password this is never typed by a human — only Packer uses
    it, over WinRM, for the lifetime of one build instance — so it is random
    rather than a passphrase, with none of the typability trade-off ADR 0001
    had to make.

    Composed to satisfy Windows' default password-complexity policy explicitly
    (upper, lower, digit and symbol all present) rather than hoping a random
    string happens to contain all four: `net user` rejects a non-compliant
    password, and it would do so inside user_data where the failure surfaces
    only as an unexplained WinRM timeout several minutes later.
    """
    alphabet = string.ascii_letters + string.digits
    body = "".join(secrets.choice(alphabet) for _ in range(20))
    return (
        secrets.choice(string.ascii_uppercase)
        + secrets.choice(string.ascii_lowercase)
        + secrets.choice(string.digits)
        + secrets.choice("!@#%^*-_=+")
        + body
    )


def wireguard_config_filename(deployment_id):
    """Filename for a Deployment's WireGuard client config.

    Deliberately does *not* include the lab name. A WireGuard client app names
    the tunnel after the file, and Linux interface names cap at 15 characters —
    "webapp-pentest" alone is already 14, so a "<lab-name>-<deployment-id>"
    scheme (as first sketched in docs/adr/0016) could not fit. The Deployment ID
    alone is what has to be unique; the lab name is recorded in
    deploy-summary.json, which is where anything needing it should look.
    """
    return f"lab-{deployment_id}.conf"


def get_current_ip():
    """Return the student's current public IP as a /32 CIDR string.

    Used to restrict gateway access to the student's IP only, so the VPN and
    Guacamole ports are not exposed to the whole internet. Raises on failure
    rather than falling back to a default CIDR — a failed deploy the caller
    can retry is a far better outcome than silently guessing a gateway-access
    restriction wrong, whichever direction that guess errs in.
    """
    try:
        ip = urllib.request.urlopen(
            "https://checkip.amazonaws.com", timeout=5
        ).read().decode().strip()
        return f"{ip}/32"
    except Exception as e:
        print(f"Error: could not detect current IP ({e}). Pass --allowed-cidrs explicitly.", file=sys.stderr)
        sys.exit(1)


def validate_lab(lab):
    """Check that the lab YAML contains all required top-level keys.

    ssh_key_name is intentionally not required: machine instances already use
    password auth (the Lab Password) for SSH/VNC/RDP, so a key pair adds
    nothing there. It only affects direct SSH access to the gateway itself
    (a troubleshooting convenience, not part of the designed access path),
    and requiring it would mean every Learner Lab student needs to create an
    EC2 key pair before their first deploy.
    """
    for key in ("name", "gateway", "network", "machines"):
        if key not in lab:
            print(f"Error: lab definition missing required field: '{key}'", file=sys.stderr)
            sys.exit(1)
    if "instance_type" not in lab["gateway"]:
        print("Error: lab gateway missing required field: 'instance_type'", file=sys.stderr)
        sys.exit(1)
    validate_image_ref(lab["gateway"], "gateway")
    for key in ("vpc_cidr", "public_subnet_cidr", "private_subnet_cidr"):
        if key not in lab["network"]:
            print(f"Error: lab network missing required field: '{key}'", file=sys.stderr)
            sys.exit(1)
    for m in lab.get("machines", []):
        # `subnet` used to be a per-machine choice of public or private. It was
        # removed rather than defaulted: lab machines are frequently and
        # deliberately vulnerable, isolating them from the internet is a stated
        # requirement rather than a default, and an advisory constraint is one
        # a lab can quietly break. A lab needing a machine reached only via
        # another expresses that with `ingress_from`, which is what the public
        # subnet was previously being used to approximate.
        if "subnet" in m:
            print(
                f"Error: machine '{m['name']}' sets 'subnet', which is no longer a "
                f"per-machine choice — every lab machine runs in the private subnet, and "
                f"the gateway is the only internet-facing instance. If this machine "
                f"should be reachable only via another, use 'ingress_from: [<machine>]' "
                f"instead. Remove the 'subnet' field.",
                file=sys.stderr,
            )
            sys.exit(1)
        validate_image_ref(m, f"machine '{m['name']}'")
    validate_topology(lab)
    validate_capture(lab)


GUAC_PROTOCOLS = ("ssh", "vnc", "rdp", "none")


def validate_topology(lab):
    """Check guac_protocol values and that ingress_from names real machines.

    Both failure modes are quiet ones without this. A misspelled guac_protocol
    silently produces a machine with no Guacamole connection at all — the
    gateway template emits a block per known protocol and simply skips anything
    else — and an ingress_from naming a machine that is absent or disabled only
    surfaces as a Terraform key-lookup error long after the useful context is
    gone.
    """
    enabled = {m["name"] for m in lab.get("machines", []) if m.get("enabled", True)}
    for m in lab.get("machines", []):
        protocol = m.get("guac_protocol")
        if protocol is not None and protocol not in GUAC_PROTOCOLS:
            print(
                f"Error: machine '{m['name']}' has guac_protocol '{protocol}' — must be "
                f"one of {', '.join(GUAC_PROTOCOLS)}. Use 'none' for a machine that is "
                f"deliberately not reachable from the gateway.",
                file=sys.stderr,
            )
            sys.exit(1)

        sources = m.get("ingress_from") or []
        if sources and not m.get("enabled", True):
            continue
        for source in sources:
            if source == m["name"]:
                print(f"Error: machine '{m['name']}' lists itself in ingress_from.",
                      file=sys.stderr)
                sys.exit(1)
            if source not in enabled:
                known = ", ".join(sorted(enabled)) or "(none)"
                print(
                    f"Error: machine '{m['name']}' has ingress_from '{source}', which is "
                    f"not an enabled machine in this lab. Enabled machines: {known}.",
                    file=sys.stderr,
                )
                sys.exit(1)
        # A machine reachable only from named peers is not reachable from the
        # gateway, so Guacamole cannot connect to it. Catching this here stops a
        # lab shipping a connection that is guaranteed to time out.
        if sources and m.get("guac_protocol", "ssh") != "none":
            print(
                f"Error: machine '{m['name']}' restricts ingress to "
                f"{', '.join(sources)}, so the gateway cannot reach it — but it declares "
                f"guac_protocol '{m.get('guac_protocol', 'ssh')}', which would publish a "
                f"Guacamole connection that can never connect. Set guac_protocol: none.",
                file=sys.stderr,
            )
            sys.exit(1)


def validate_capture(lab):
    """Check the capture-and-grading fields hang together (docs/adr/0012, 0014).

    Run as part of validate_lab, so an authoring mistake here surfaces at deploy
    time rather than weeks later when a student first presses Capture — by which
    point the deployment that was supposed to be submitted may be gone.

    Every field involved is optional: a lab with nothing to submit declares no
    capturable machines and never mentions a grading account.
    """
    grading_account = lab.get("grading_account_id")
    if grading_account is not None:
        # Quoting matters in YAML here: an unquoted 12-digit account ID with a
        # leading zero is parsed as an integer and loses it. Checking the type
        # catches that, which a regex on str(value) would silently accept.
        if not isinstance(grading_account, str) or not (
            grading_account.isdigit() and len(grading_account) == 12
        ):
            print(
                f"Error: grading_account_id must be a quoted 12-digit AWS account ID, "
                f"got {grading_account!r}. Quote it in the YAML "
                f"(grading_account_id: \"012345678901\") so a leading zero survives parsing.",
                file=sys.stderr,
            )
            sys.exit(1)

    capturable = [m for m in lab.get("machines", []) if m.get("capturable")]
    for m in lab.get("machines", []):
        checks = m.get("grading_checks")
        if checks and not m.get("capturable"):
            print(
                f"Error: machine '{m['name']}' declares grading_checks but is not "
                f"capturable. Grading runs against a Captured Image, so a machine with "
                f"checks must also be marked 'capturable: true'.",
                file=sys.stderr,
            )
            sys.exit(1)
        for check in checks or []:
            if not check_command(check):
                print(
                    f"Error: machine '{m['name']}' has a grading_checks entry with no "
                    f"command: {check!r}. Each entry is either a shell command string, "
                    f"or a mapping with 'command' (and optionally 'name').",
                    file=sys.stderr,
                )
                sys.exit(1)

    # A capturable machine with nowhere to send the image is the failure this
    # ADR 0012 field exists to prevent, so it is an error rather than a warning:
    # capture would otherwise appear to succeed while the educator received
    # nothing, with no signal to either party that anything was wrong.
    if capturable and not grading_account:
        names = ", ".join(m["name"] for m in capturable)
        print(
            f"Error: machine(s) {names} are marked capturable, but the lab has no "
            f"grading_account_id — there is no account to share a Captured Image with. "
            f"Add the educator's 12-digit AWS account ID to the lab definition.",
            file=sys.stderr,
        )
        sys.exit(1)


def check_command(check):
    """The shell command of a grading_checks entry, or None if it has none.

    An entry is either a bare command string or a mapping carrying `command`
    plus an optional display `name`. Both forms are accepted for the same reason
    an image manifest's `roles` list accepts both — the short form reads better
    for the common case, and the mapping is there when a label is worth having.
    """
    if isinstance(check, str):
        return check.strip() or None
    if isinstance(check, dict):
        command = check.get("command")
        return command.strip() if isinstance(command, str) and command.strip() else None
    return None


def check_name(check, index):
    """Display label for a grading check — its `name`, else its position."""
    if isinstance(check, dict) and check.get("name"):
        return str(check["name"])
    return f"check {index + 1}"


def validate_image_ref(spec, label):
    """Check that a gateway or machine names exactly one source for its AMI.

    Three are allowed, in descending order of how often they should be used:
    `image` (a lab image built from images/<name>.yaml and recorded in the
    registry), `base_os` (a stock vendor image resolved fresh at deploy time,
    for machines needing no customisation), and `ami_id` (a literal, kept as an
    escape hatch). Requiring exactly one avoids ambiguity about which wins.
    """
    refs = [k for k in ("image", "base_os", "ami_id") if spec.get(k)]
    if len(refs) != 1:
        found = ", ".join(refs) if refs else "none"
        print(
            f"Error: {label} must specify exactly one of 'image' (a built lab image), "
            f"'base_os' (a stock vendor image), or 'ami_id' (a literal AMI ID) — found {found}.",
            file=sys.stderr,
        )
        sys.exit(1)


def validate_key_pair(key_name, region):
    """Verify the named EC2 key pair exists in the student's AWS account.

    Failing early here gives a clear error message instead of a cryptic
    Terraform error buried in apply output.
    """
    ec2 = boto3.client("ec2", region_name=region)
    try:
        ec2.describe_key_pairs(KeyNames=[key_name])
    except ClientError as e:
        if e.response["Error"]["Code"] == "InvalidKeyPair.NotFound":
            print(
                f"Error: key pair '{key_name}' not found in AWS.\n"
                f"Create it in the AWS console under EC2 → Key Pairs, "
                f"then download the .pem file.",
                file=sys.stderr,
            )
            sys.exit(1)
        raise


def ensure_state_bucket():
    """Create the S3 bucket for Terraform remote state if it doesn't exist.

    The bucket name is derived from the AWS account ID so it is globally unique
    and consistent across invocations without configuration. Versioning is
    enabled so Terraform state can be recovered if accidentally corrupted.
    Returns (bucket_name, region).
    """
    sts = boto3.client("sts")
    account_id = sts.get_caller_identity()["Account"]
    region = boto3.session.Session().region_name or "us-east-1"
    bucket = f"lab-deploy-tfstate-{account_id}"

    s3 = boto3.client("s3", region_name=region)
    try:
        s3.head_bucket(Bucket=bucket)
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code not in ("404", "NoSuchBucket"):
            raise
        print(f"Creating state bucket: {bucket}")
        if region == "us-east-1":
            # us-east-1 does not accept a LocationConstraint — it is the default.
            s3.create_bucket(Bucket=bucket)
        else:
            s3.create_bucket(
                Bucket=bucket,
                CreateBucketConfiguration={"LocationConstraint": region},
            )
        s3.put_bucket_versioning(
            Bucket=bucket,
            VersioningConfiguration={"Status": "Enabled"},
        )

    return bucket, region


def load_lab(lab_name):
    """Load and parse a lab definition YAML from the labs/ directory."""
    path = os.path.join(LABS_DIR, f"{lab_name}.yaml")
    if not os.path.exists(path):
        print(f"Error: lab definition not found: {path}", file=sys.stderr)
        sys.exit(1)
    with open(path) as f:
        return yaml.safe_load(f)


def get_current_lab():
    """Return the name of the currently deployed lab, or None."""
    if os.path.exists(CURRENT_LAB_FILE):
        with open(CURRENT_LAB_FILE) as f:
            return f.read().strip()
    return None


def set_current_lab(lab_name):
    """Record the currently deployed lab name."""
    with open(CURRENT_LAB_FILE, "w") as f:
        f.write(lab_name)


def clear_current_lab():
    """Remove the current-lab tracking file."""
    if os.path.exists(CURRENT_LAB_FILE):
        os.remove(CURRENT_LAB_FILE)


def write_tfvars(lab, amis, usernames, lab_password, deployment_id, gateway_allowed_cidrs, wg_server_private, wg_server_public, wg_client_private, wg_client_public):
    """Serialise the lab definition and generated keys to terraform.tfvars.json.

    Terraform reads this file automatically because it matches the tfvars.json
    naming convention. Using a structured JSON object as a single variable keeps
    the Terraform variable interface clean — one variable for the whole lab.

    `amis` maps machine name (and "__gateway__") to an already-resolved AMI ID,
    so Terraform never sees an image name or a base OS — resolution is entirely
    a cli.py concern and the Terraform interface is unchanged by ADR 0009.
    `usernames` does the same for each machine's AMI login user, since that
    also varies by base OS (e.g. "ubuntu" vs Debian's "admin") and boot-time
    user_data needs to know it to set the shared lab password.
    """
    tfvars = {
        "lab": {
            "name": lab["name"],
            "ssh_key_name": lab.get("ssh_key_name"),
            "lab_password": lab_password,
            # Passed through to Terraform (rather than kept only in cli.py) for
            # the same reason as lab_password: it becomes a Terraform output, so
            # "cli.py status" can re-derive the WireGuard config filename for a
            # deploy that happened in an earlier session or on another machine.
            "deployment_id": deployment_id,
            "gateway_allowed_cidrs": gateway_allowed_cidrs,
            "wireguard_server_private_key": wg_server_private,
            "wireguard_server_public_key": wg_server_public,
            "wireguard_client_private_key": wg_client_private,
            "wireguard_client_public_key": wg_client_public,
            "gateway": {
                "ami_id": amis["__gateway__"],
                "instance_type": lab["gateway"]["instance_type"],
            },
            "network": {
                "vpc_cidr": lab["network"]["vpc_cidr"],
                "public_subnet_cidr": lab["network"]["public_subnet_cidr"],
                "private_subnet_cidr": lab["network"]["private_subnet_cidr"],
            },
            "machines": [
                {
                    "name": m["name"],
                    "enabled": m.get("enabled", True),
                    "ami_id": amis[m["name"]],
                    "username": usernames[m["name"]],
                    "instance_type": m["instance_type"],
                    "open_ports": [int(p) for p in m["open_ports"]],
                    "os_family": m.get("os_family", "linux"),
                    # Default guac_protocol to rdp for Windows, ssh for everything else.
                    "guac_protocol": m.get("guac_protocol", "rdp" if m.get("os_family") == "windows" else "ssh"),
                    # Defaults to empty, meaning "use the subnet's default
                    # ingress" — so a lab that says nothing about segmentation
                    # behaves exactly as it did before this field existed.
                    "ingress_from": list(m.get("ingress_from") or []),
                }
                for m in lab["machines"]
            ],
        }
    }
    with open(TFVARS_FILE, "w") as f:
        json.dump(tfvars, f, indent=2)


def run(cmd, check=True, capture_stderr=False):
    """Run a subprocess in the Terraform directory, streaming stdout live.

    stderr is captured and only printed on failure so normal Terraform progress
    output reaches the terminal while errors are surfaced cleanly.
    """
    result = subprocess.run(
        cmd,
        cwd=TERRAFORM_DIR,
        stderr=subprocess.PIPE if capture_stderr else None,
    )
    if check and result.returncode != 0:
        if capture_stderr and result.stderr:
            print(result.stderr.decode(), file=sys.stderr)
        sys.exit(result.returncode)
    return result


def terraform_init(bucket, region, lab_name):
    """Run terraform init with the S3 backend configured for the given lab.

    Each lab gets its own state file at <lab-name>/terraform.tfstate so
    multiple lab definitions can coexist in the same S3 bucket without
    clobbering each other's state.

    -reconfigure is used so init always applies the backend config from the
    arguments rather than reading a potentially stale .terraform directory.
    Output is suppressed on success to keep the CLI output clean.
    """
    init = subprocess.run(
        [
            "terraform", "init", "-reconfigure",
            f"-backend-config=bucket={bucket}",
            f"-backend-config=key={lab_name}/terraform.tfstate",
            f"-backend-config=region={region}",
        ],
        cwd=TERRAFORM_DIR,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if init.returncode != 0:
        print(init.stdout.decode(), file=sys.stderr)
        print(init.stderr.decode(), file=sys.stderr)
        sys.exit(init.returncode)


def load_base_os_catalog():
    """Load the base-OS catalog: base OS name -> how to resolve and connect to it.

    Keeps the vendor account ID, AMI name filter, communicator and login user in
    one place instead of repeated per image, and is what makes adding an
    operating system a data change rather than a new Packer template (ADR 0009).
    """
    if not os.path.exists(BASE_OS_FILE):
        print(f"Error: base-OS catalog not found: {BASE_OS_FILE}", file=sys.stderr)
        sys.exit(1)
    with open(BASE_OS_FILE) as f:
        return yaml.safe_load(f) or {}


def discover_images():
    """Discover buildable images by scanning images/ for manifests.

    Every YAML file in images/ is an image manifest apart from the base-OS
    catalog, so adding an image means adding a file — there is no list of
    buildable images to keep in sync anywhere.
    """
    images = {}
    if not os.path.isdir(IMAGES_DIR):
        return images
    for entry in sorted(os.scandir(IMAGES_DIR), key=lambda e: e.name):
        if not entry.is_file() or not entry.name.endswith((".yaml", ".yml")):
            continue
        if os.path.abspath(entry.path) == os.path.abspath(BASE_OS_FILE):
            continue
        with open(entry.path) as f:
            images[os.path.splitext(entry.name)[0]] = yaml.safe_load(f) or {}
    return images


def load_registry():
    """Load the image registry, or an empty skeleton if none exists yet."""
    if not os.path.exists(REGISTRY_FILE):
        return {"owner_account": None, "region": None, "images": {}}
    with open(REGISTRY_FILE) as f:
        registry = yaml.safe_load(f) or {}
    registry.setdefault("images", {})
    return registry


REGISTRY_HEADER = """\
# Image registry — GENERATED by `python cli.py build`. Do not edit by hand.
#
# Records which AMI each lab image currently resolves to. Lab definitions refer
# to images by name (`image: lab-web`) and cli.py resolves them here at deploy
# time, so an AMI ID is written down once rather than copied into every lab
# that uses it. See docs/adr/0009.
#
# owner_account and region are recorded explicitly because an AMI ID is
# meaningless without them: `cli.py deploy` uses them to explain access
# failures rather than letting Terraform report a bare InvalidAMIID.NotFound.

"""


def save_registry(registry):
    """Write the image registry back, preserving its do-not-edit header."""
    with open(REGISTRY_FILE, "w") as f:
        f.write(REGISTRY_HEADER)
        yaml.safe_dump(registry, f, sort_keys=False, default_flow_style=False)


def load_sharing_state():
    """Load the record of which accounts each image has been shared with.

    Kept out of the committed registry on purpose: these are student AWS
    account IDs, and this repo is mirrored into the student-facing template
    repo (ADR 0010). Only used to warn after a rebuild and to drive --reshare.
    """
    if not os.path.exists(SHARING_STATE_FILE):
        return {}
    try:
        with open(SHARING_STATE_FILE) as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return {}


def save_sharing_state(state):
    with open(SHARING_STATE_FILE, "w") as f:
        json.dump(state, f, indent=2, sort_keys=True)


def role_display_name(role):
    """Name of a role entry, which may be a bare string or a mapping with params."""
    return role.get("role", "?") if isinstance(role, dict) else role


def generate_playbook(image_name, manifest, path, windows=False):
    """Write the throwaway playbook Packer runs for one image build.

    The manifest's roles list is written through verbatim: it is already
    Ansible's own role syntax, including the mapping form for parameterised
    roles, so nothing here has to interpret or translate it (ADR 0009).

    `windows` changes two things that would otherwise fail on a Windows target:
    privilege escalation, and the Debian-only cleanup task appended below.
    """
    roles = manifest.get("roles") or []
    if not roles:
        print(f"Error: image '{image_name}' has no roles in its manifest.", file=sys.stderr)
        sys.exit(1)
    play = {
        "name": f"Build {image_name}",
        "hosts": "all",
        "roles": roles,
    }
    if windows:
        # No `become`. Packer connects as Administrator, which is already
        # privileged, and Ansible's Windows become (runas) needs explicit
        # configuration and fails outright without it — so a blanket become:
        # true would break every Windows play rather than helping any.
        #
        # No apt cleanup either: the post_task below is Debian-only, and while
        # its `when` guard would skip it, the guard evaluates a fact gathered
        # from a Linux-shaped fact set. Omitting it entirely is clearer than
        # relying on a conditional never to match.
        pass
    else:
        play["become"] = True
        # Shared cleanup every Debian-family image wants. Guarded rather than
        # unconditional so it stays harmless if a non-apt base OS is added.
        play["post_tasks"] = [
            {
                "name": "Clean apt cache",
                "ansible.builtin.apt": {"clean": True},
                "when": 'ansible_os_family == "Debian"',
            }
        ]
    with open(path, "w") as f:
        f.write("# GENERATED by 'cli.py build' from an image manifest. Do not edit.\n")
        yaml.safe_dump([play], f, sort_keys=False, default_flow_style=False)


def read_built_ami(manifest_path):
    """Extract the AMI ID from Packer's manifest (artifact_id is 'region:ami-id')."""
    if not os.path.exists(manifest_path):
        return None
    with open(manifest_path) as f:
        manifest = json.load(f)
    builds = manifest.get("builds", [])
    if not builds:
        return None
    return builds[-1].get("artifact_id", "").split(":")[-1] or None


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()


def resolve_stock_ami(base_os, catalog, region):
    """Resolve the most recent vendor AMI for a base OS, or None if not found.

    Lets a lab definition name a stock image (`base_os: ubuntu-22.04`) for
    machines needing no customisation, instead of pinning an AMI ID that goes
    stale as the vendor publishes updates and is wrong outside one region.
    """
    base = catalog.get(base_os)
    if not base:
        return None
    ec2 = boto3.client("ec2", region_name=region)
    response = ec2.describe_images(
        Owners=[base["owner"]],
        Filters=[
            {"Name": "name", "Values": [base["filter"]]},
            {"Name": "root-device-type", "Values": ["ebs"]},
            {"Name": "virtualization-type", "Values": ["hvm"]},
        ],
    )
    images = sorted(response.get("Images", []), key=lambda i: i["CreationDate"])
    return images[-1]["ImageId"] if images else None


def resolve_lab_amis(lab, region, strict=True):
    """Resolve every machine's AMI ID from its image reference.

    Returns ({machine name or "__gateway__": ami_id}, registry). With
    strict=False an unresolvable reference yields a placeholder instead of
    exiting — destroy needs the Terraform variable populated to evaluate
    for_each, but tears down whatever is in state regardless of its value.
    """
    registry = load_registry()
    catalog = load_base_os_catalog()
    cache = {}

    def fail(message):
        if strict:
            print(f"Error: {message}", file=sys.stderr)
            sys.exit(1)
        return PLACEHOLDER_AMI

    def resolve(spec, label):
        if spec.get("ami_id"):
            return spec["ami_id"]
        if spec.get("image"):
            name = spec["image"]
            entry = registry.get("images", {}).get(name) or {}
            if not entry.get("ami_id"):
                known = ", ".join(sorted(registry.get("images", {}))) or "(none)"
                return fail(
                    f"{label} references image '{name}', which is not in the image "
                    f"registry. Registered images: {known}. Build it with "
                    f"'python cli.py build --image {name}'."
                )
            return entry["ami_id"]
        base_os = spec.get("base_os")
        if base_os not in cache:
            try:
                cache[base_os] = resolve_stock_ami(base_os, catalog, region)
            except ClientError as e:
                cache[base_os] = None
                if strict:
                    print(f"Error: could not resolve base_os '{base_os}' in {region}: {e}",
                          file=sys.stderr)
                    sys.exit(1)
        if not cache[base_os]:
            known = ", ".join(sorted(catalog)) or "(none)"
            return fail(
                f"{label} references base_os '{base_os}', which could not be resolved "
                f"in {region}. Known base operating systems: {known}."
            )
        return cache[base_os]

    amis = {"__gateway__": resolve(lab["gateway"], "gateway")}
    for m in lab["machines"]:
        if not m.get("enabled", True):
            # Disabled machines are never launched, but Terraform still needs a
            # value for them. Resolving properly would mean AWS lookups, and
            # access warnings, for images nobody is going to use.
            amis[m["name"]] = PLACEHOLDER_AMI
            continue
        amis[m["name"]] = resolve(m, f"machine '{m['name']}'")
    return amis, registry


def resolve_lab_usernames(lab, strict=True):
    """Resolve every machine's AMI login username from its image reference.

    Purely local, unlike AMI resolution — the base-OS catalog and image
    registry already say what login user was baked in at build time
    (images/base-os.yaml's `username` field), so no AWS call is needed.

    Reads an `image:` reference's base_os from the image *registry*, not the
    manifest — the registry is deploy-time data (copied to the student-facing
    runner repo), while manifests are build-time-only inputs that are
    deliberately not shipped there (SETUP.md). Reading the manifest instead
    broke deploys on the runner: the machine's base_os silently resolved to
    None because the manifest simply wasn't present.

    A machine pinned to a raw `ami_id` bypasses both `image` and `base_os`,
    so there's no catalog entry to look a username up in — that has to be
    supplied explicitly as a `username` field alongside `ami_id`, and this
    fails rather than guessing, since a wrong guess only surfaces as a failed
    login at boot with no direct console access to debug it from. strict=False
    mirrors resolve_lab_amis: destroy needs *a* value to populate the
    Terraform variable, not a *correct* one, since it tears down whatever is
    in state regardless.
    """
    catalog = load_base_os_catalog()
    registry = load_registry()

    def fail(message):
        if strict:
            print(f"Error: {message}", file=sys.stderr)
            sys.exit(1)
        return "ubuntu"

    def resolve(spec, label):
        if spec.get("image"):
            name = spec["image"]
            base_os = registry.get("images", {}).get(name, {}).get("base_os")
            if not base_os:
                return fail(
                    f"{label} references image '{name}', which has no base_os recorded "
                    f"in the image registry. Rebuild it with 'python cli.py build "
                    f"--image {name}' to backfill this."
                )
        elif spec.get("base_os"):
            base_os = spec["base_os"]
        elif spec.get("ami_id"):
            if not spec.get("username"):
                return fail(
                    f"{label} uses a literal ami_id but has no 'username' field. "
                    f"The login user baked into a raw AMI can't be looked up in the "
                    f"base-OS catalog, so it must be given explicitly."
                )
            return spec["username"]
        else:
            return fail(f"{label} has no image reference to resolve a login user from.")
        base = catalog.get(base_os)
        if not base:
            return fail(f"{label} references unknown base_os '{base_os}'.")
        return base["username"]

    usernames = {"__gateway__": resolve(lab["gateway"], "gateway")}
    for m in lab["machines"]:
        if not m.get("enabled", True):
            # Mirrors resolve_lab_amis: a disabled machine never boots, so its
            # image reference (however broken, e.g. windows-2022 pre-catalog)
            # doesn't need to resolve to anything real.
            usernames[m["name"]] = "ubuntu"
            continue
        usernames[m["name"]] = resolve(m, f"machine '{m['name']}'")
    return usernames


def preflight_image_access(amis, registry, region):
    """Warn if any resolved AMI is unreachable with the current credentials.

    Warns rather than fails on purpose. Once images are pre-shared to a cohort
    the deploying account is deliberately *not* the owning account, so a
    mismatch is the expected state and a hard failure would block the very
    path this is meant to support (ADR 0009).
    """
    ami_ids = sorted({a for a in amis.values() if a and a != PLACEHOLDER_AMI})
    if not ami_ids:
        return
    ec2 = boto3.client("ec2", region_name=region)
    try:
        found = {i["ImageId"] for i in ec2.describe_images(ImageIds=ami_ids)["Images"]}
    except ClientError:
        # describe_images rejects the whole call if any single ID is
        # inaccessible, so fall back to one call each to name the offender.
        found = set()
        for ami_id in ami_ids:
            try:
                ec2.describe_images(ImageIds=[ami_id])
                found.add(ami_id)
            except ClientError:
                pass

    missing = [a for a in ami_ids if a not in found]
    if not missing:
        return

    print(file=sys.stderr)
    for ami_id in missing:
        users = sorted("gateway" if n == "__gateway__" else n for n, a in amis.items() if a == ami_id)
        print(f"  WARNING: {ami_id} ({', '.join(users)}) is not accessible in {region} "
              f"with these credentials.", file=sys.stderr)
    owner = registry.get("owner_account")
    if owner:
        print(f"  These images are owned by account {owner}. Deploying from a different\n"
              f"  account requires them to be shared with you first — the educator runs:\n"
              f"    python cli.py share-image --all --accounts <cohort file>", file=sys.stderr)
    print("  Continuing anyway; Terraform will fail if they really are unavailable.\n",
          file=sys.stderr)


LAB_NAME_PLACEHOLDER = "__LAB_NAME__"


def validate_lab_name(name):
    """Check a new lab's name is usable as a repo name, a filename, and a tag.

    Rejected rather than sanitised: a name silently changed out from under the
    educator would then disagree with whatever they typed into the deployer's
    ?lab= URL parameter, and that mismatch surfaces much later as a confusing
    "lab definition not found" during a student's deploy.

    Note the name carries no "-lab" suffix — the lab is `pivoting`, not
    `pivoting-lab`. The lab- marker lives in the repo name prefix instead.
    See docs/adr/0018.
    """
    if not name or not all(c.isalnum() or c == "-" for c in name):
        print(f"Error: lab name '{name}' must contain only letters, digits, and hyphens.",
              file=sys.stderr)
        sys.exit(1)
    if name != name.lower():
        print(f"Error: lab name '{name}' must be lowercase — it becomes a repo name, "
              f"a filename, and an AWS resource tag.", file=sys.stderr)
        sys.exit(1)
    if name.startswith("-") or name.endswith("-"):
        print(f"Error: lab name '{name}' must not start or end with a hyphen.", file=sys.stderr)
        sys.exit(1)
    if name.endswith("-lab") or name.startswith("lab-"):
        print(f"Error: lab name '{name}' should not carry a 'lab' prefix or suffix — the "
              f"repo is named raon-cibear-lab-{name.removeprefix('lab-').removesuffix('-lab')} "
              f"and the marker lives there. See docs/adr/0018.", file=sys.stderr)
        sys.exit(1)


def cmd_new_lab(args):
    """Scaffold a new Lab Repo on disk from lab-generic.yaml and lab-template/.

    Creates a complete, independent repo directory — one Lab Definition plus the
    thin workflows that call this engine's reusable ones — for the educator to
    push wherever they want. It deliberately does not touch GitHub: creating a
    remote repo is an outward-facing, hard-to-undo action, and doing it from a
    scaffolding command would mean `new-lab` could not be safely re-run or
    experimented with. See docs/adr/0017.

    There is no central labs/ copy of the result. One lab, one repo — this
    project has twice had to fix a manual-sync trap (ADR 0007, ADR 0013) and
    does not need a third.
    """
    validate_lab_name(args.name)

    for required in (GENERIC_LAB_FILE, LAB_TEMPLATE_DIR):
        if not os.path.exists(required):
            print(f"Error: missing scaffold source: {required}", file=sys.stderr)
            sys.exit(1)

    repo_name = f"raon-cibear-lab-{args.name}"
    # The folder is lab-<name> while the GitHub repo is raon-cibear-lab-<name>.
    # The prefix earns its keep on GitHub, where every project repo shares one
    # flat namespace; inside the hub working directory everything is already
    # raon-cibear, so repeating it in every sibling folder name is noise. The
    # hub's .gitignore lists these folders by the short name.
    dir_name = f"lab-{args.name}"
    parent = os.path.abspath(args.path) if args.path else os.path.dirname(os.path.abspath(
        os.path.dirname(__file__)))
    target = os.path.join(parent, dir_name)

    if os.path.exists(target):
        print(f"Error: {target} already exists. Delete it or pass --path to scaffold "
              f"somewhere else.", file=sys.stderr)
        sys.exit(1)
    if not os.path.isdir(parent):
        print(f"Error: parent directory does not exist: {parent}", file=sys.stderr)
        sys.exit(1)

    def substitute(text):
        return text.replace(LAB_NAME_PLACEHOLDER, args.name)

    # Copy the template tree, substituting the lab name into every file. All of
    # them are small text files, so this is a read-transform-write rather than a
    # copy followed by an edit pass.
    written = []
    for root, _dirs, files in os.walk(LAB_TEMPLATE_DIR):
        relative = os.path.relpath(root, LAB_TEMPLATE_DIR)
        out_dir = target if relative == "." else os.path.join(target, relative)
        os.makedirs(out_dir, exist_ok=True)
        for filename in sorted(files):
            with open(os.path.join(root, filename)) as f:
                content = substitute(f.read())
            out_path = os.path.join(out_dir, substitute(filename))
            with open(out_path, "w") as f:
                f.write(content)
            written.append(os.path.relpath(out_path, target))

    with open(GENERIC_LAB_FILE) as f:
        lab_yaml = substitute(f.read())
    lab_path = os.path.join(target, "labs", f"{args.name}.yaml")
    os.makedirs(os.path.dirname(lab_path), exist_ok=True)
    with open(lab_path, "w") as f:
        f.write(lab_yaml)
    written.append(os.path.relpath(lab_path, target))

    # git init only — no commit, no remote, no push. The scaffold is left as
    # unstaged changes so the educator can read the diff before it becomes
    # history, and choose their own remote.
    git_initialised = False
    if shutil.which("git"):
        result = subprocess.run(
            ["git", "init", "-b", "main", target],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        git_initialised = result.returncode == 0

    print(f"Created {dir_name}/ at {target}\n")
    for path in sorted(written):
        print(f"  {path}")
    print()
    if git_initialised:
        print("  Initialised an empty git repo (no commit made).")
    print("\nNext steps:")
    print(f"  1. Edit labs/{args.name}.yaml — the TODOs in it are the parts that must change.")
    print("  2. Delete the machines the exercise doesn't need. Compose images from the")
    print("     role catalog in the engine README if none of the existing ones fit.")
    print(f"  3. Add '/{dir_name}/' to the hub repo's .gitignore — lab repos are colocated")
    print("     siblings, not part of the hub.")
    print(f"  4. Commit, then push to a GitHub repo named '{repo_name}' and mark it a "
          f"template repo so students can use it.")
    print(f"  5. Point the deployer app at it with ?lab={args.name}&repo={repo_name}")


def cmd_build(args):
    """Build one or all lab images with Packer + Ansible.

    Every image goes through the same generic Packer template; what differs
    between them lives entirely in the image manifest and the base-OS catalog.
    The resulting AMI ID is written to the image registry, so lab definitions
    never need editing after a build (ADR 0009).
    """
    images = discover_images()
    if not images:
        print(f"No image manifests found in {IMAGES_DIR}.", file=sys.stderr)
        sys.exit(1)

    catalog = load_base_os_catalog()
    to_build = [args.image] if args.image else list(images)
    for name in to_build:
        if name not in images:
            known = ", ".join(sorted(images)) or "(none)"
            print(f"Error: unknown image '{name}'. Known images: {known}", file=sys.stderr)
            sys.exit(1)
        base_os = images[name].get("base_os")
        if base_os not in catalog:
            known = ", ".join(sorted(catalog)) or "(none)"
            print(f"Error: image '{name}' uses base_os '{base_os}', which is not in the "
                  f"catalog. Known base operating systems: {known}", file=sys.stderr)
            sys.exit(1)

    region = boto3.session.Session().region_name or "us-east-1"
    try:
        account_id = boto3.client("sts").get_caller_identity()["Account"]
    except (ClientError, BotoCoreError) as e:
        print(f"Error: could not determine the AWS account to build in ({e}).", file=sys.stderr)
        sys.exit(1)

    print("Initialising Packer plugins...")
    init = subprocess.run(
        ["packer", "init", "."],
        cwd=PACKER_DIR,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if init.returncode != 0:
        print(init.stderr.decode(), file=sys.stderr)
        sys.exit(init.returncode)

    registry = load_registry()
    sharing = load_sharing_state()
    packer_manifest = os.path.join(PACKER_DIR, "manifest.json")
    results = {}

    # Narrow Packer's temporary security group to this machine. Packer's own
    # default opens the communicator's port to 0.0.0.0/0 for the life of the
    # build, which for a Windows build means an unencrypted WinRM listener with
    # Basic auth enabled, reachable by anyone. Detected once rather than per
    # image so a multi-image build makes one call.
    build_cidr = get_current_ip()
    print(f"Restricting build instance access to {build_cidr}")

    for name in to_build:
        manifest = images[name]
        base = catalog[manifest["base_os"]]
        # The communicator recorded in the base-OS catalog is what decides
        # whether this is a Windows build — it is already the field that says
        # how Packer connects, so nothing new has to be authored per image.
        windows = base.get("communicator", "ssh") == "winrm"
        generate_playbook(name, manifest, GENERATED_PLAYBOOK, windows=windows)

        # Remove any manifest from a previous build so a Packer failure can't
        # leave a stale AMI ID to be misread as this build's result.
        if os.path.exists(packer_manifest):
            os.remove(packer_manifest)

        source = "amazon-ebs.windows" if windows else "amazon-ebs.linux"
        build_env = dict(os.environ)
        if windows:
            # Passed through the environment rather than as a -var, so the
            # build password never appears in the process list. Fresh per
            # build, and destroyed by sysprep before the AMI is captured.
            build_env["PKR_VAR_winrm_password"] = generate_build_password()

        roles = ", ".join(role_display_name(r) for r in manifest["roles"])
        duration = "30-45 minutes" if windows else "15-20 minutes"
        print(f"\nBuilding {name} — {manifest['base_os']}, roles: {roles} ({duration})\n")
        result = subprocess.run(
            [
                "packer", "build",
                f"-only={source}",
                "-var", f"region={region}",
                "-var", f"image_name={name}",
                "-var", f"image_description={(manifest.get('description') or '').strip()}",
                "-var", f"base_ami_owner={base['owner']}",
                "-var", f"base_ami_filter={base['filter']}",
                "-var", f"username={base['username']}",
                "-var", f"instance_type={manifest.get('instance_type', 't3.micro')}",
                "-var", f"root_device_name={base['root_device_name']}",
                "-var", f"root_volume_size_gb={manifest.get('root_volume_size_gb', 8)}",
                "-var", f"playbook_file={GENERATED_PLAYBOOK}",
                "-var", f"roles_path={os.path.join(PACKER_DIR, 'ansible', 'roles')}",
                "-var", f"build_source_cidrs=[\"{build_cidr}\"]",
                "generic.pkr.hcl",
            ],
            cwd=PACKER_DIR,
            env=build_env,
        )
        if result.returncode != 0:
            sys.exit(result.returncode)

        ami_id = read_built_ami(packer_manifest)
        if not ami_id:
            print(f"Error: build of '{name}' succeeded but recorded no AMI ID.", file=sys.stderr)
            sys.exit(1)

        results[name] = (registry.get("images", {}).get(name, {}).get("ami_id"), ami_id)
        registry.setdefault("images", {})[name] = {
            "ami_id": ami_id,
            "base_os": manifest["base_os"],
            "built": utc_now(),
        }

    registry["owner_account"] = account_id
    registry["region"] = region
    save_registry(registry)
    if os.path.exists(GENERATED_PLAYBOOK):
        os.remove(GENERATED_PLAYBOOK)

    print("\nBuild complete. Image registry updated — no lab definitions need editing.")
    stale = []
    for name, (previous, ami_id) in results.items():
        print(f"  {name}: {ami_id}")
        shared_with = sharing.get(name, {}).get("accounts", [])
        if previous and previous != ami_id and shared_with:
            stale.append((name, shared_with))

    # A rebuild mints a brand-new AMI shared with nobody, so a cohort that
    # could deploy yesterday breaks today with a bare InvalidAMIID.NotFound.
    # Resharing stays opt-in: granting other accounts launch access should be
    # deliberate, not a side effect of building an image (ADR 0010).
    if stale:
        print()
        for name, accounts in stale:
            print(f"  WARNING: '{name}' was previously shared with {len(accounts)} account(s), "
                  f"but the new AMI is shared with none of them.")
        if args.reshare:
            print("\nResharing rebuilt images...")
            for name, accounts in stale:
                ok, failures = share_image_with_accounts(name, registry, accounts, sharing)
                print(f"  {name}: reshared with {ok} of {len(accounts)} account(s)")
                for account_id, message in failures:
                    print(f"    FAILED {account_id}: {message}", file=sys.stderr)
            save_sharing_state(sharing)
        else:
            print("\n  Re-share before students deploy:")
            print("    python cli.py share-image --all --accounts cohort.txt")
            print("  (or re-run the build with --reshare to do it automatically)")


def share_ami_with_account(ec2, ami_id, account_id, snapshot_ids):
    """Grant one account launch access to one AMI and its backing snapshots.

    Snapshot access is granted alongside the AMI because launch permission on
    its own is not enough — the target account cannot launch without
    createVolumePermission on the backing EBS snapshot(s) too. That pairing is
    the whole reason this is a named function rather than a bare API call: it is
    the step that is easy to half-do, and both callers (cli.py share-image for
    Lab Images, cli.py capture for Captured Images) need it done the same way.
    """
    ec2.modify_image_attribute(
        ImageId=ami_id,
        LaunchPermission={"Add": [{"UserId": account_id}]},
    )
    for snapshot_id in snapshot_ids:
        ec2.modify_snapshot_attribute(
            SnapshotId=snapshot_id,
            Attribute="createVolumePermission",
            OperationType="add",
            UserIds=[account_id],
        )


def ami_snapshot_ids(image):
    """EBS snapshot IDs backing an AMI, from a describe_images entry."""
    return [bdm["Ebs"]["SnapshotId"] for bdm in image.get("BlockDeviceMappings", []) if "Ebs" in bdm]


def share_image_with_accounts(image_name, registry, account_ids, sharing):
    """Grant launch access on one image's AMI and its snapshots to each account.

    Snapshot access is granted alongside the AMI because launch permission on
    its own is not enough — the target account cannot launch without
    createVolumePermission on the backing EBS snapshot(s) too.

    Returns (successes, [(account_id, message), ...]) and records what was
    shared in `sharing`. A failure on one account does not stop the rest: a
    single malformed ID must not abort a whole cohort (ADR 0010).
    """
    entry = registry.get("images", {}).get(image_name) or {}
    ami_id = entry.get("ami_id")
    region = registry.get("region") or boto3.session.Session().region_name or "us-east-1"
    if not ami_id:
        return 0, [(None, f"'{image_name}' has no AMI in the registry — build it first")]

    ec2 = boto3.client("ec2", region_name=region)
    try:
        image = ec2.describe_images(ImageIds=[ami_id])["Images"][0]
    except (ClientError, IndexError) as e:
        return 0, [(None, f"could not read {ami_id} for '{image_name}': {e}")]
    snapshot_ids = ami_snapshot_ids(image)

    # Sharing state is per-AMI: if this image has been rebuilt since the last
    # share, previously-shared accounts do not carry over to the new AMI.
    record = sharing.setdefault(image_name, {"ami_id": ami_id, "accounts": []})
    if record.get("ami_id") != ami_id:
        record["ami_id"] = ami_id
        record["accounts"] = []

    successes, failures = 0, []
    for account_id in account_ids:
        try:
            share_ami_with_account(ec2, ami_id, account_id, snapshot_ids)
        except ClientError as e:
            failures.append((account_id, str(e)))
            continue
        successes += 1
        if account_id not in record["accounts"]:
            record["accounts"].append(account_id)
    return successes, failures


def collect_account_ids(args):
    """Read target account IDs from --account-id or a cohort file.

    The cohort file is one 12-digit AWS account ID per line, '#' starting a
    comment. It is gitignored: it identifies individual students, and this
    repo is mirrored into the student-facing template repo (ADR 0010).
    """
    if args.account_id:
        return [args.account_id]
    if not os.path.exists(args.accounts):
        print(f"Error: cohort file not found: {args.accounts}", file=sys.stderr)
        sys.exit(1)
    account_ids = []
    with open(args.accounts) as f:
        for lineno, raw in enumerate(f, start=1):
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            if not (line.isdigit() and len(line) == 12):
                print(f"Error: {args.accounts} line {lineno}: '{line}' is not a 12-digit "
                      f"AWS account ID.", file=sys.stderr)
                sys.exit(1)
            account_ids.append(line)
    if not account_ids:
        print(f"Error: no account IDs found in {args.accounts}.", file=sys.stderr)
        sys.exit(1)
    return account_ids


def cmd_share_image(args):
    """Share built lab images with one account or a whole cohort.

    Educator to student: pre-share every image to each student's AWS account
    before they deploy, since nothing in the self-service flow can do it
    automatically (ADR 0010). Student to educator: the same command with a
    single --account-id shares a captured image back for grading.
    """
    registry = load_registry()
    if not registry.get("images"):
        print("Error: the image registry is empty — build an image first "
              "('python cli.py build').", file=sys.stderr)
        sys.exit(1)

    if args.all:
        image_names = sorted(registry["images"])
    elif args.image in registry["images"]:
        image_names = [args.image]
    else:
        known = ", ".join(sorted(registry["images"])) or "(none)"
        print(f"Error: '{args.image}' is not in the image registry. Registered: {known}",
              file=sys.stderr)
        sys.exit(1)

    account_ids = collect_account_ids(args)
    sharing = load_sharing_state()

    total, all_failures = 0, []
    for image_name in image_names:
        ami_id = registry["images"][image_name].get("ami_id", "?")
        print(f"Sharing {image_name} ({ami_id}) with {len(account_ids)} account(s)...")
        successes, failures = share_image_with_accounts(image_name, registry, account_ids, sharing)
        total += successes
        for account_id, message in failures:
            print(f"  FAILED {account_id or image_name}: {message}", file=sys.stderr)
        all_failures.extend(failures)
    save_sharing_state(sharing)

    print(f"\nShared {total} image/account pair(s) across {len(image_names)} image(s).")
    if all_failures:
        print(f"{len(all_failures)} failure(s) — see above.", file=sys.stderr)
        sys.exit(1)


def cmd_deploy(args):
    """Deploy a lab environment from a YAML definition.

    Generates fresh WireGuard keys, ensures the S3 state bucket exists,
    writes tfvars, runs terraform apply, then prints connection details and
    writes the WireGuard client config file.
    """
    lab = load_lab(args.lab)
    validate_lab(lab)

    allowed_cidrs = args.allowed_cidrs
    if not allowed_cidrs:
        current_ip = get_current_ip()
        print(f"Restricting gateway access to current IP: {current_ip}")
        allowed_cidrs = [current_ip]

    print(f"\nDeploying lab: {lab['name']}")
    if lab.get("description"):
        print(f"  {lab['description'].strip()}")
    print()

    print("Generating WireGuard keys...")
    wg_server_private, wg_server_public = generate_wireguard_keypair()
    wg_client_private, wg_client_public = generate_wireguard_keypair()

    print("Generating Lab Password...")
    lab_password = generate_lab_password()
    deployment_id = generate_deployment_id()
    print(f"Deployment ID: {deployment_id}")

    print("Initialising Terraform...")
    bucket, region = ensure_state_bucket()
    if lab.get("ssh_key_name"):
        validate_key_pair(lab["ssh_key_name"], region)
    terraform_init(bucket, region, lab["name"])

    print("Resolving machine images...")
    amis, registry = resolve_lab_amis(lab, region)
    usernames = resolve_lab_usernames(lab)
    preflight_image_access(amis, registry, region)

    write_tfvars(lab, amis, usernames, lab_password, deployment_id, allowed_cidrs, wg_server_private, wg_server_public, wg_client_private, wg_client_public)

    print("Applying Terraform configuration (this may take a few minutes)...\n")
    run(["terraform", "apply", "-auto-approve"], capture_stderr=True)

    set_current_lab(args.lab)

    print("\nDeployment complete.")
    _print_outputs(
        wg_client_private=wg_client_private,
        wg_server_public=wg_server_public,
        lab_password=lab_password,
        deployment_id=deployment_id,
    )


def terraform_outputs():
    """Read `terraform output -json` as a dict, or None if there is nothing there.

    Returns None for every flavour of "no deploy to read" — a failed command,
    empty output, unparseable output, or an empty object — so callers can treat
    the absence of a deployment as one case rather than four.
    """
    result = subprocess.run(
        ["terraform", "output", "-json"],
        cwd=TERRAFORM_DIR,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if result.returncode != 0 or not result.stdout.strip():
        return None
    try:
        outputs = json.loads(result.stdout)
    except json.JSONDecodeError:
        return None
    return outputs or None


def cmd_status(_args):
    """Print the current state of the deployed lab from Terraform outputs."""
    lab_name = get_current_lab()
    if not lab_name:
        print("No lab is currently deployed.")
        return

    bucket, region = ensure_state_bucket()
    terraform_init(bucket, region, lab_name)

    outputs = terraform_outputs()
    if outputs is None:
        print("No lab is currently deployed.")
        return

    _print_outputs(outputs)


def cmd_destroy(args):
    """Destroy all AWS resources provisioned by the last deploy.

    Also deletes the local tfvars file and current-lab tracker so stale
    config doesn't persist. The S3 state bucket is retained — it can be
    reused by future deploys.
    """
    # --lab overrides the locally tracked current lab. Needed in CI: each
    # workflow run is a fresh checkout, so .current-lab (gitignored, never
    # committed) never exists there — the lab name must be passed explicitly.
    lab_name = args.lab or get_current_lab()
    if not lab_name:
        print("No lab is currently deployed.")
        return

    # terraform destroy still needs a value for the required "lab" variable to
    # evaluate the config's for_each expressions, even though it doesn't need
    # the original deploy's actual secrets — destroy tears down whatever's in
    # state regardless of these values, it doesn't diff them the way apply
    # does. Locally this "worked" by accident because terraform.tfvars.json
    # from the last deploy was still on disk; a fresh CI checkout never has
    # one. Placeholder values are safe here since the machine list (which
    # does need to match state's for_each keys) comes from the unchanged lab
    # YAML, not from these secrets.
    lab = load_lab(lab_name)
    bucket, region = ensure_state_bucket()
    # Image references still have to resolve to something for Terraform to
    # evaluate for_each, but destroy removes whatever is in state regardless of
    # the value — so an image that was never built, or a stock AMI lookup that
    # fails, degrades to a placeholder rather than blocking teardown.
    amis, _ = resolve_lab_amis(lab, region, strict=False)
    usernames = resolve_lab_usernames(lab, strict=False)
    write_tfvars(
        lab,
        amis,
        usernames,
        lab_password="unused-for-destroy",
        deployment_id="unused-for-destroy",
        gateway_allowed_cidrs=["0.0.0.0/0"],
        wg_server_private="",
        wg_server_public="",
        wg_client_private="",
        wg_client_public="",
    )

    terraform_init(bucket, region, lab_name)

    print("Destroying lab infrastructure...\n")
    run(["terraform", "destroy", "-auto-approve"], capture_stderr=True)
    if os.path.exists(TFVARS_FILE):
        os.remove(TFVARS_FILE)
    # Remove the destroyed Deployment's WireGuard config before the summary that
    # names it — its keys and gateway endpoint are dead now, and leaving it on
    # disk means a directory that accumulates one stale tunnel file per deploy.
    # Read the name from the summary rather than globbing, so this can only ever
    # delete the file this deploy wrote.
    try:
        with open(SUMMARY_FILE) as f:
            conf_name = json.load(f).get("wireguard_config_file")
    except (OSError, json.JSONDecodeError):
        conf_name = None
    if conf_name:
        conf_path = os.path.join(os.path.dirname(__file__), conf_name)
        if os.path.exists(conf_path):
            os.remove(conf_path)
            print(f"Removed stale WireGuard config: {conf_name}")
    if os.path.exists(SUMMARY_FILE):
        os.remove(SUMMARY_FILE)
    clear_current_lab()
    print("\nLab destroyed successfully.")


def capturable_machines(lab):
    """Enabled machines in a Lab Definition marked `capturable: true`.

    Disabled machines are excluded because there is no running instance to
    capture — a machine authored `enabled: false` was never deployed.
    """
    return [m for m in lab.get("machines", []) if m.get("capturable") and m.get("enabled", True)]


def cmd_capture(args):
    """Capture capturable machines into Captured Images and share them for grading.

    A Captured Image is a one-off AMI of a Student's own, possibly-modified
    machine, shared once to the Grading Account named in the Lab Definition. It
    is deliberately *not* added to image-registry.yaml: it is a submission, not a
    reusable Lab Image. See docs/adr/0012.

    Deliberately a separate action from destroy — a Student may want to submit a
    checkpoint mid-exercise without tearing the lab down, and folding capture
    into destroy would slow the common case (cleaning up) for the sake of the
    rarer one (submitting).
    """
    lab_name = args.lab or get_current_lab()
    if not lab_name:
        print("Error: no lab specified and no lab is currently deployed.", file=sys.stderr)
        sys.exit(1)

    lab = load_lab(lab_name)
    validate_lab(lab)

    targets = capturable_machines(lab)
    if not targets:
        print(
            f"Error: no machine in lab '{lab_name}' is marked 'capturable: true', so there "
            f"is nothing to submit. The educator marks the machine whose disk state matters "
            f"for grading in the lab definition — most machines in a lab are infrastructure "
            f"and are never captured.",
            file=sys.stderr,
        )
        sys.exit(1)

    grading_account = lab["grading_account_id"]

    bucket, region = ensure_state_bucket()
    terraform_init(bucket, region, lab_name)
    outputs = terraform_outputs()
    if outputs is None:
        print(
            f"Error: lab '{lab_name}' does not appear to be deployed — there is no "
            f"Terraform state to read instance IDs from. Capture works against a running "
            f"deployment, so deploy first.",
            file=sys.stderr,
        )
        sys.exit(1)

    deployed = outputs.get("machines", {}).get("value", {})
    deployment_id = outputs.get("deployment_id", {}).get("value") or "unknown"
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")

    ec2 = boto3.client("ec2", region_name=region)
    print(f"Capturing from deployment {deployment_id} of lab '{lab_name}'")
    print(f"Grading account: {grading_account}\n")

    captured = []
    for machine in targets:
        name = machine["name"]
        entry = {"machine": name, "ami_id": None, "ami_name": None,
                 "shared_with": None, "error": None}
        captured.append(entry)

        instance = deployed.get(name)
        if not instance or not instance.get("instance_id"):
            entry["error"] = "no running instance found in Terraform state"
            print(f"  {name}: SKIPPED — {entry['error']}", file=sys.stderr)
            continue

        # The Deployment ID is what makes this name unique. Without it, a student
        # capturing the same machine from a second deployment would collide with
        # their own earlier submission (AMI names must be unique per account).
        ami_name = f"capture-{lab_name}-{name}-{deployment_id}-{stamp}"
        entry["ami_name"] = ami_name

        try:
            print(f"  {name}: creating image from {instance['instance_id']}...")
            response = ec2.create_image(
                InstanceId=instance["instance_id"],
                Name=ami_name,
                Description=(
                    f"Captured Image of machine '{name}' from lab '{lab_name}', "
                    f"deployment {deployment_id}."
                ),
                # AWS reboots the instance by default so the snapshot is
                # filesystem-consistent. --no-reboot trades that guarantee for
                # not interrupting a student mid-exercise; the default keeps the
                # guarantee, because a submission that can't be read reliably is
                # worse than a lab session briefly interrupted.
                NoReboot=args.no_reboot,
                TagSpecifications=[{
                    "ResourceType": "image",
                    "Tags": [
                        {"Key": "Name", "Value": ami_name},
                        {"Key": "raon-cibear:lab", "Value": lab_name},
                        {"Key": "raon-cibear:machine", "Value": name},
                        {"Key": "raon-cibear:deployment-id", "Value": deployment_id},
                        {"Key": "raon-cibear:kind", "Value": "captured-image"},
                    ],
                }],
            )
            ami_id = response["ImageId"]
            entry["ami_id"] = ami_id
            print(f"  {name}: {ami_id} — waiting for it to become available "
                  f"(this usually takes several minutes)...")

            # Wait before sharing so a reported success means the educator can
            # actually launch it. Snapshot IDs also have to be readable to grant
            # createVolumePermission, which share_ami_with_account needs.
            waiter = ec2.get_waiter("image_available")
            waiter.wait(ImageIds=[ami_id], WaiterConfig={"Delay": 15, "MaxAttempts": 80})

            image = ec2.describe_images(ImageIds=[ami_id])["Images"][0]
            share_ami_with_account(ec2, ami_id, grading_account, ami_snapshot_ids(image))
            entry["shared_with"] = grading_account
            print(f"  {name}: shared with {grading_account}")
        except (ClientError, BotoCoreError, IndexError) as e:
            # One machine failing must not abandon the others — same reasoning as
            # cmd_share_image tolerating one bad account in a cohort.
            entry["error"] = str(e)
            print(f"  {name}: FAILED — {e}", file=sys.stderr)

    summary = {
        "deployment_id": deployment_id,
        "lab_name": lab_name,
        "grading_account_id": grading_account,
        "captured": captured,
    }
    with open(CAPTURE_SUMMARY_FILE, "w") as f:
        json.dump(summary, f, indent=2)

    shared = [c for c in captured if c["shared_with"]]
    print(f"\nCaptured and shared {len(shared)} of {len(captured)} machine(s).")
    for c in captured:
        state = f"shared with {c['shared_with']}" if c["shared_with"] else f"FAILED: {c['error']}"
        print(f"  {c['machine']}: {c['ami_id'] or '-'} — {state}")
    print("\nCaptured Images are not deleted by 'cli.py destroy' — a submission has to "
          "outlive the lab it came from.")
    if len(shared) != len(captured):
        sys.exit(1)


def read_submissions(path):
    """Read the grading submissions list: one "<ami-id> <student-identifier>" per line.

    Gitignored, for the same reason as the cohort file in ADR 0010 — it
    identifies individual students by pairing them with their submitted work.

    The student identifier is free text (the rest of the line) so an educator can
    use whatever their institution actually gives them — a matriculation number,
    an email, a name — without this tool imposing a format on it.
    """
    if not os.path.exists(path):
        print(f"Error: submissions file not found: {path}", file=sys.stderr)
        sys.exit(1)
    submissions = []
    with open(path) as f:
        for lineno, raw in enumerate(f, start=1):
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split(None, 1)
            ami_id = parts[0]
            if not ami_id.startswith("ami-"):
                print(f"Error: {path} line {lineno}: '{ami_id}' is not an AMI ID "
                      f"(expected '<ami-id> <student identifier>').", file=sys.stderr)
                sys.exit(1)
            submissions.append((ami_id, parts[1].strip() if len(parts) > 1 else ami_id))
    if not submissions:
        print(f"Error: no submissions found in {path}.", file=sys.stderr)
        sys.exit(1)
    return submissions


def grading_target_machine(lab, requested):
    """Pick which machine's grading_checks a submission should be graded against.

    A submission is one AMI, but a Lab Definition may mark more than one machine
    capturable — in which case the tool cannot tell which one a given AMI came
    from and asks rather than guessing at a student's grade.
    """
    targets = capturable_machines(lab)
    if requested:
        for m in targets:
            if m["name"] == requested:
                return m
        known = ", ".join(m["name"] for m in targets) or "(none)"
        print(f"Error: '{requested}' is not a capturable machine in this lab. "
              f"Capturable machines: {known}", file=sys.stderr)
        sys.exit(1)
    if not targets:
        print("Error: this lab marks no machine 'capturable: true', so it declares "
              "nothing to grade.", file=sys.stderr)
        sys.exit(1)
    if len(targets) > 1:
        names = ", ".join(m["name"] for m in targets)
        print(f"Error: this lab has more than one capturable machine ({names}), so "
              f"which one a submitted AMI came from is ambiguous. Pass --machine "
              f"<name> to say which machine's grading_checks to run.", file=sys.stderr)
        sys.exit(1)
    return targets[0]


def default_subnet_id(ec2):
    """A subnet in the account's default VPC, for launching a graded instance into.

    Grading runs in the educator's own account, on a throwaway instance that
    exists for a couple of minutes. Using the default VPC keeps that from
    requiring any provisioned networking of its own — deliberately unlike a
    Deployment, which builds its own VPC precisely so lab machines are isolated.
    """
    subnets = ec2.describe_subnets(
        Filters=[{"Name": "default-for-az", "Values": ["true"]}]
    ).get("Subnets", [])
    if not subnets:
        print("Error: no default subnet found in this region. Grading launches its "
              "temporary instance into the default VPC; create one, or run grading in "
              "a region that has one.", file=sys.stderr)
        sys.exit(1)
    return subnets[0]["SubnetId"]


def wait_for_ssh(host, port=22, timeout=300):
    """Block until a TCP connect to the SSH port succeeds, or the timeout expires.

    An instance reaching "running" only means the hypervisor started it; sshd
    inside the guest comes up later. Polling the port is what distinguishes "the
    check failed" from "we asked too early", which otherwise looks identical in
    a pass/fail table.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=10):
                return True
        except OSError:
            time.sleep(5)
    return False


def run_grading_checks(machine, host, username, key_file):
    """Run each of a machine's grading_checks over SSH. Pass iff the command exits 0.

    Exit code is the entire contract, and the tool never inspects what a command
    actually does — that is what lets grading logic live wholly in the Lab
    Definition, with no lab-specific code here. See docs/adr/0014.
    """
    results = []
    for index, check in enumerate(machine.get("grading_checks") or []):
        command = check_command(check)
        label = check_name(check, index)
        completed = subprocess.run(
            [
                "ssh",
                "-i", key_file,
                # The instance is brand new and single-use, so there is no known
                # host key to compare against and nothing is gained by recording
                # one. Writing to /dev/null keeps these throwaway hosts out of
                # the educator's real known_hosts file.
                "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null",
                "-o", "LogLevel=ERROR",
                "-o", "ConnectTimeout=15",
                "-o", "BatchMode=yes",
                f"{username}@{host}",
                command,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=120,
        )
        results.append({
            "name": label,
            "command": command,
            "passed": completed.returncode == 0,
            "exit_code": completed.returncode,
            "output": completed.stdout.decode(errors="replace").strip()[-2000:],
        })
    return results


def grade_one_submission(ec2, ami_id, student, machine, username, args, subnet_id, security_group_id):
    """Launch one Captured Image, run its checks, and tear the instance back down.

    Always terminates what it launched, including on failure — a grading run over
    a whole cohort must not leave a trail of billed instances behind if a
    submission misbehaves.
    """
    instance_id = None
    try:
        reservation = ec2.run_instances(
            ImageId=ami_id,
            InstanceType=args.instance_type,
            KeyName=args.key_name,
            MinCount=1,
            MaxCount=1,
            NetworkInterfaces=[{
                "DeviceIndex": 0,
                "SubnetId": subnet_id,
                "Groups": [security_group_id],
                # A public IP is how the educator's machine reaches it to run the
                # checks over SSH. The security group restricts who that can be.
                "AssociatePublicIpAddress": True,
                "DeleteOnTermination": True,
            }],
            TagSpecifications=[{
                "ResourceType": "instance",
                "Tags": [
                    {"Key": "Name", "Value": f"grading-{student}"},
                    {"Key": "raon-cibear:kind", "Value": "grading-instance"},
                ],
            }],
        )
        instance_id = reservation["Instances"][0]["InstanceId"]
        ec2.get_waiter("instance_running").wait(
            InstanceIds=[instance_id], WaiterConfig={"Delay": 10, "MaxAttempts": 60}
        )
        described = ec2.describe_instances(InstanceIds=[instance_id])
        host = described["Reservations"][0]["Instances"][0].get("PublicIpAddress")
        if not host:
            return {"error": "instance launched but received no public IP", "checks": []}

        if not wait_for_ssh(host):
            return {"error": f"SSH on {host} did not become reachable within 5 minutes",
                    "checks": []}

        return {"error": None, "checks": run_grading_checks(machine, host, username, args.key_file)}
    except (ClientError, BotoCoreError, subprocess.TimeoutExpired) as e:
        return {"error": str(e), "checks": []}
    finally:
        if instance_id:
            try:
                ec2.terminate_instances(InstanceIds=[instance_id])
                ec2.get_waiter("instance_terminated").wait(
                    InstanceIds=[instance_id], WaiterConfig={"Delay": 15, "MaxAttempts": 40}
                )
            except (ClientError, BotoCoreError) as e:
                # Report loudly rather than swallow: a leaked instance costs money
                # and the educator is the only one who can clean it up.
                print(f"    WARNING: could not terminate {instance_id} — terminate it "
                      f"manually. ({e})", file=sys.stderr)


def cmd_grade(args):
    """Grade a batch of Captured Images against a lab's declared grading_checks.

    Each submission is launched as a short-lived instance in the educator's own
    account, authenticated with the educator's own EC2 keypair rather than the
    student's Lab Password — which is generated per-deployment and which the
    educator has no reliable way to know. Checks run over SSH; a zero exit code
    is a pass. See docs/adr/0014.

    One submission failing does not abort the run, so a whole cohort's results
    still arrive when a single image is broken (precedent: cmd_share_image).
    """
    lab = load_lab(args.lab)
    validate_lab(lab)
    machine = grading_target_machine(lab, args.machine)

    checks = machine.get("grading_checks") or []
    if not checks:
        print(f"Error: machine '{machine['name']}' declares no grading_checks, so there "
              f"is nothing to grade. Add shell commands to the lab definition — each one "
              f"passes if it exits 0.", file=sys.stderr)
        sys.exit(1)

    if not os.path.exists(args.key_file):
        print(f"Error: private key file not found: {args.key_file}", file=sys.stderr)
        sys.exit(1)

    submissions = read_submissions(args.submissions)
    usernames = resolve_lab_usernames(lab)
    username = usernames[machine["name"]]

    region = boto3.session.Session().region_name or "us-east-1"
    ec2 = boto3.client("ec2", region_name=region)
    validate_key_pair(args.key_name, region)
    subnet_id = default_subnet_id(ec2)

    # Restricted to the machine running grading, not 0.0.0.0/0 — these instances
    # boot from student-modified images and are deliberately not exposed further
    # than the one host that has to reach them.
    allowed_cidr = args.allowed_cidr or get_current_ip()
    group_name = f"raon-cibear-grading-{generate_deployment_id()}"
    print(f"Grading {len(submissions)} submission(s) of lab '{args.lab}' "
          f"against machine '{machine['name']}' ({len(checks)} check(s))")
    print(f"  Region: {region}   SSH allowed from: {allowed_cidr}\n")

    group = ec2.create_security_group(
        GroupName=group_name,
        Description="Temporary SSH access for raon-cibear grading. Safe to delete.",
    )
    security_group_id = group["GroupId"]
    results = []
    try:
        ec2.authorize_security_group_ingress(
            GroupId=security_group_id,
            IpPermissions=[{
                "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                "IpRanges": [{"CidrIp": allowed_cidr, "Description": "grading host"}],
            }],
        )
        for ami_id, student in submissions:
            print(f"  {student} ({ami_id}): launching...")
            outcome = grade_one_submission(
                ec2, ami_id, student, machine, username, args, subnet_id, security_group_id
            )
            outcome.update({"student": student, "ami_id": ami_id})
            results.append(outcome)
            if outcome["error"]:
                print(f"    ERROR: {outcome['error']}", file=sys.stderr)
            else:
                for check in outcome["checks"]:
                    print(f"    {'PASS' if check['passed'] else 'FAIL'}  {check['name']}")
    finally:
        try:
            ec2.delete_security_group(GroupId=security_group_id)
        except (ClientError, BotoCoreError) as e:
            print(f"WARNING: could not delete security group {group_name} ({e}).",
                  file=sys.stderr)

    print_grading_table(results, checks)


def print_grading_table(results, checks):
    """Print the pass/fail table across every submission in the run."""
    labels = [check_name(c, i) for i, c in enumerate(checks)]
    student_width = max([len("Student")] + [len(r["student"]) for r in results])
    header = "  " + "Student".ljust(student_width) + "  " + "  ".join(labels) + "   Result"
    print("\n" + header)
    print("  " + "-" * (len(header) - 2))

    for r in results:
        if r["error"]:
            cells = ["  ?  ".center(len(label)) for label in labels]
            verdict = "ERROR"
        else:
            cells = [
                ("PASS" if c["passed"] else "FAIL").center(len(label))
                for c, label in zip(r["checks"], labels)
            ]
            verdict = "PASS" if all(c["passed"] for c in r["checks"]) else "FAIL"
        print("  " + r["student"].ljust(student_width) + "  " + "  ".join(cells) + f"   {verdict}")

    passed = sum(1 for r in results if not r["error"] and all(c["passed"] for c in r["checks"]))
    errored = sum(1 for r in results if r["error"])
    print(f"\n  {passed} of {len(results)} submission(s) passed every check.")
    if errored:
        print(f"  {errored} could not be graded — see the errors above.", file=sys.stderr)


def _print_outputs(outputs=None, wg_client_private=None, wg_server_public=None, lab_password=None, deployment_id=None):
    """Format and print deployment outputs: gateway IP, Guacamole URL, machine list,
    and WireGuard client config.

    Can be called with raw Terraform output JSON (from status) or with the keys
    generated during deploy (to avoid a second terraform output call).
    """
    if outputs is None:
        result = subprocess.run(
            ["terraform", "output", "-json"],
            cwd=TERRAFORM_DIR,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if result.returncode != 0:
            return
        try:
            outputs = json.loads(result.stdout)
        except json.JSONDecodeError:
            return

    gateway_ip = outputs.get("gateway_public_ip", {}).get("value", "n/a")
    guacamole_url = outputs.get("guacamole_url", {}).get("value", "n/a")
    machines = outputs.get("machines", {}).get("value", {})
    skipped = outputs.get("skipped_machines", {}).get("value", [])
    key_name = outputs.get("ssh_key_name", {}).get("value")

    # On a fresh deploy the password is available directly; on status it is
    # read from the sensitive Terraform output (terraform output -json includes
    # sensitive values, unlike plain "terraform output").
    if lab_password is None:
        lab_password = outputs.get("lab_password", {}).get("value", "n/a")
    # Same treatment as lab_password — on status this comes back from Terraform
    # state, so the config filename stays stable across sessions.
    if deployment_id is None:
        deployment_id = outputs.get("deployment_id", {}).get("value") or "unknown"

    print(f"  Gateway:       {gateway_ip}")
    print(f"  Deployment ID: {deployment_id}")
    print(f"  Guacamole:     {guacamole_url}  (student / {lab_password})")
    print(f"  Lab password:  {lab_password}  (also used for SSH, VNC, and RDP logins)")
    print("  Note: gateway may take 3-5 minutes to finish initialising")
    print()

    for name, m in sorted(machines.items()):
        print(f"  {name}  [{m.get('subnet', 'private')} subnet]")
        print(f"    Instance ID: {m['instance_id']}")
        print(f"    Private IP:  {m['private_ip']}")
        if m.get("public_ip"):
            print(f"    Public IP:   {m['public_ip']}")
        if m.get("os_family") == "windows":
            print("    Note: Windows takes longer than Linux to finish first boot — the")
            print("    Guacamole RDP connection may refuse for several minutes after deploy.")
        print()

    for name in skipped:
        print(f"  [SKIPPED] {name} — disabled in lab definition")
    if skipped:
        print()

    # Build the WireGuard client config string. On a fresh deploy the private key
    # is available directly; on status it is read from the sensitive Terraform output.
    wg_config = outputs.get("wireguard_client_config", {}).get("value")

    if wg_client_private and wg_server_public and gateway_ip != "n/a":
        vpc_cidr = None
        try:
            with open(TFVARS_FILE) as f:
                vpc_cidr = json.load(f)["lab"]["network"]["vpc_cidr"]
        except Exception:
            pass
        if vpc_cidr:
            wg_config = "\n".join([
                "[Interface]",
                f"PrivateKey = {wg_client_private}",
                "Address = 10.10.0.2/24",
                "",
                "[Peer]",
                f"PublicKey = {wg_server_public}",
                f"Endpoint = {gateway_ip}:51820",
                f"AllowedIPs = {vpc_cidr}",
                "PersistentKeepalive = 25",
                "",
            ])

    conf_name = None
    if wg_config:
        # Named after the Deployment ID rather than a fixed "lab-gw.conf", so a
        # redeploy (or a second lab) doesn't silently overwrite the tunnel the
        # student already imported. See docs/adr/0016 and
        # wireguard_config_filename() for why the lab name is left out.
        conf_name = wireguard_config_filename(deployment_id)
        conf_path = os.path.join(os.path.dirname(__file__), conf_name)
        with open(conf_path, "w") as f:
            f.write(wg_config)
        print(f"  WireGuard config written to: {conf_name}")
        print("  Import it into the WireGuard app to connect to the lab network.")
        print()

    if key_name and machines:
        print(f"  SSH (via WireGuard): ssh -i {key_name}.pem ubuntu@<private-ip>")

    # Structured summary alongside the human-readable output above. Written so
    # callers that can't read stdout — e.g. a CI job's artifact upload step —
    # have a machine-readable way to get the same information.
    summary = {
        "deployment_id": deployment_id,
        "lab_name": get_current_lab(),
        "gateway_ip": gateway_ip,
        "guacamole_url": guacamole_url,
        "lab_password": lab_password,
        "ssh_key_name": key_name,
        "machines": machines,
        "skipped_machines": skipped,
        # The filename is no longer a constant, so consumers (the deployer app,
        # a CI artifact step) must read it from here rather than hardcode it.
        "wireguard_config_file": conf_name,
    }
    with open(SUMMARY_FILE, "w") as f:
        json.dump(summary, f, indent=2)


def main():
    def summarise(manifest):
        text = (manifest.get("description") or "").strip()
        return text.splitlines()[0] if text else "lab image"

    images = discover_images()
    image_names = list(images)
    image_descriptions = "\n".join(
        f"  {name}  {summarise(m)}" for name, m in images.items()
    ) if images else "  (none found in images/)"

    parser = argparse.ArgumentParser(
        description="Deploy and manage security lab environments on AWS.",
        epilog=(
            "Examples:\n"
            "  python cli.py new-lab forensics\n"
            "  python cli.py deploy --lab webapp-pentest\n"
            "  python cli.py deploy --lab pivoting --allowed-cidrs 203.0.113.5/32\n"
            "  python cli.py build --image lab-web\n"
            "  python cli.py share-image --all --accounts cohort.txt\n"
            "  python cli.py share-image --image lab-web --account-id 123456789012\n"
            "  python cli.py status\n"
            "  python cli.py capture --lab pivoting\n"
            "  python cli.py grade --lab pivoting --all --submissions submissions.txt \\\n"
            "      --key-name grading-key --key-file ~/grading-key.pem\n"
            "  python cli.py destroy\n"
            "\n"
            "Lab definitions live in the labs/ directory as YAML files.\n"
            "AWS credentials must be configured via environment variables or ~/.aws/credentials.\n"
            "Terraform must be installed and on your PATH."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    new_lab_parser = subparsers.add_parser(
        "new-lab",
        help="Scaffold a new lab repo from the generic template",
        description=(
            "Scaffold a new Lab Repo on disk: one lab definition seeded from\n"
            "lab-generic.yaml, plus the thin deploy/capture/destroy workflows that call\n"
            "this engine's reusable ones.\n"
            "\n"
            "Creates the directory raon-cibear-lab-<NAME> next to this repo (override\n"
            "with --path) and runs 'git init' in it. Nothing is committed, and nothing\n"
            "is created on GitHub — pushing is a deliberate step you take yourself.\n"
            "\n"
            "From then on the lab is edited in its own repo. There is no central copy\n"
            "of it here to keep in sync."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    new_lab_parser.add_argument(
        "name",
        metavar="NAME",
        help=(
            "Lab name, lowercase letters/digits/hyphens — e.g. 'pivoting'. No '-lab' "
            "suffix: the repo is raon-cibear-lab-<NAME> and the marker lives there."
        ),
    )
    new_lab_parser.add_argument(
        "--path",
        metavar="DIR",
        help="Parent directory to create the lab repo in. Defaults to this repo's parent.",
    )
    new_lab_parser.set_defaults(func=cmd_new_lab)

    build_parser = subparsers.add_parser(
        "build",
        help="Build lab images with Packer",
        description=(
            "Build lab images using Packer + Ansible. Each image is described by a\n"
            "manifest in images/ naming a base OS and a list of Ansible roles; all of\n"
            "them share one generic Packer template.\n"
            "\n"
            f"{image_descriptions}\n"
            "\n"
            "Omit --image to build every image sequentially.\n"
            "Resulting AMI IDs are written to image-registry.yaml, so lab definitions\n"
            "that reference an image by name need no editing after a build.\n"
            "\n"
            "Packer must be installed and on your PATH.\n"
            "AWS credentials must be configured via environment variables or ~/.aws/credentials."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    build_parser.add_argument(
        "--image",
        choices=image_names or None,
        metavar="NAME",
        help=f"Image to build ({', '.join(image_names)}). Omit to build all.",
    )
    build_parser.add_argument(
        "--reshare",
        action="store_true",
        help=(
            "After building, re-share any rebuilt image with the accounts it was "
            "previously shared with. Off by default: a rebuild produces a new AMI "
            "that is shared with nobody, and granting other accounts access should "
            "be deliberate rather than a side effect of a build."
        ),
    )
    build_parser.set_defaults(func=cmd_build)

    share_parser = subparsers.add_parser(
        "share-image",
        help="Share built lab images with other AWS accounts",
        description=(
            "Share built lab images — and their underlying EBS snapshot(s) — with\n"
            "other AWS accounts, using AWS's native AMI launch-permission sharing\n"
            "(no S3, no custom transfer mechanism).\n"
            "\n"
            "Educator to student: images stay private, so every student's account must\n"
            "be granted access before they can deploy. Share the whole set to a whole\n"
            "cohort in one go:\n"
            "  python cli.py share-image --all --accounts cohort.txt\n"
            "\n"
            "Student to educator: the same command with a single --account-id shares a\n"
            "captured image back for grading or analysis.\n"
            "\n"
            "A malformed or unusable account ID is reported and skipped rather than\n"
            "aborting the run, so one bad entry cannot strand a whole cohort.\n"
            "\n"
            "AMI IDs come from image-registry.yaml — images must already be built."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    which_image = share_parser.add_mutually_exclusive_group(required=True)
    which_image.add_argument(
        "--image",
        metavar="NAME",
        help="Single image to share, as named in image-registry.yaml.",
    )
    which_image.add_argument(
        "--all",
        action="store_true",
        help="Share every image in the registry.",
    )
    who = share_parser.add_mutually_exclusive_group(required=True)
    who.add_argument(
        "--account-id",
        metavar="ACCOUNT_ID",
        help="A single AWS account ID to share with.",
    )
    who.add_argument(
        "--accounts",
        metavar="FILE",
        help=(
            "Cohort file of AWS account IDs, one per line, '#' for comments. "
            "Keep it out of version control — it identifies individual students."
        ),
    )
    share_parser.set_defaults(func=cmd_share_image)

    deploy_parser = subparsers.add_parser(
        "deploy",
        help="Deploy a lab environment",
        description=(
            "Deploy a lab environment defined by a YAML file in the labs/ directory.\n"
            "\n"
            "This will:\n"
            "  1. Generate a WireGuard keypair for the VPN tunnel\n"
            "  2. Create an S3 bucket for Terraform state (if it doesn't exist)\n"
            "  3. Provision a VPC, gateway EC2 instance (WireGuard + Guacamole),\n"
            "     and one EC2 instance per enabled machine in the lab definition\n"
            "  4. Write a WireGuard client config file (lab-<deployment-id>.conf) for VPN access\n"
            "\n"
            "The gateway may take 3-5 minutes to finish initialising after Terraform completes."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    deploy_parser.add_argument(
        "--lab",
        required=True,
        metavar="NAME",
        help="Lab name — must match a file in labs/<NAME>.yaml",
    )
    deploy_parser.add_argument(
        "--allowed-cidrs",
        nargs="+",
        metavar="CIDR",
        help=(
            "One or more CIDRs allowed to reach the gateway (WireGuard port 51820/udp "
            "and Guacamole port 8080/tcp). Defaults to the current machine's public IP."
        ),
    )
    deploy_parser.set_defaults(func=cmd_deploy)

    status_parser = subparsers.add_parser(
        "status",
        help="Show current lab status",
        description=(
            "Print the current state of the deployed lab: gateway IP, Guacamole URL,\n"
            "machine instance IDs and private IPs, and WireGuard client config path.\n"
            "\n"
            "Reads from Terraform state — no AWS API calls are made directly."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    status_parser.set_defaults(func=cmd_status)

    capture_parser = subparsers.add_parser(
        "capture",
        help="Capture machines into AMIs and share them for grading",
        description=(
            "Capture each machine marked 'capturable: true' in the lab definition into a\n"
            "one-off AMI, and share it with the grading account named in that same\n"
            "definition.\n"
            "\n"
            "This is how a student submits work: the AMI is a snapshot of their own\n"
            "machine's disk state, shared once to the educator's account. It is not added\n"
            "to image-registry.yaml — a submission is not a reusable lab image.\n"
            "\n"
            "Separate from destroy on purpose: a checkpoint can be captured mid-exercise\n"
            "without tearing the lab down. Captured images survive a later destroy.\n"
            "\n"
            "The lab must currently be deployed — instance IDs come from Terraform state.\n"
            "One machine failing does not stop the others."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    capture_parser.add_argument(
        "--lab",
        metavar="NAME",
        help="Lab name. Defaults to the currently deployed lab; required in CI, where "
             "a fresh checkout has no record of one.",
    )
    capture_parser.add_argument(
        "--no-reboot",
        action="store_true",
        help=(
            "Do not reboot the instance before snapshotting it. Faster and "
            "non-disruptive, but the filesystem may be captured mid-write — AWS cannot "
            "guarantee consistency without the reboot."
        ),
    )
    capture_parser.set_defaults(func=cmd_capture)

    grade_parser = subparsers.add_parser(
        "grade",
        help="Run a lab's grading checks against submitted AMIs",
        description=(
            "Grade a batch of captured images against the grading_checks declared on a\n"
            "lab's capturable machine.\n"
            "\n"
            "Each submission is launched as a temporary instance in your own account,\n"
            "authenticated with your own EC2 keypair — not the student's Lab Password,\n"
            "which is generated per-deployment and which you have no way to know. Each\n"
            "check is a shell command run over SSH; exit code 0 is a pass. Every instance\n"
            "is terminated once its checks have run.\n"
            "\n"
            "  python cli.py grade --lab pivoting --all \\\n"
            "      --submissions submissions.txt --key-name grading-key --key-file ~/grading-key.pem\n"
            "\n"
            "The submissions file is one '<ami-id> <student identifier>' per line, '#' for\n"
            "comments. Keep it out of version control — it identifies individual students.\n"
            "\n"
            "One submission failing is reported and skipped, not fatal to the run."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    grade_parser.add_argument(
        "--lab", required=True, metavar="NAME",
        help="Lab name — must match a file in labs/<NAME>.yaml",
    )
    grade_parser.add_argument(
        "--all", action="store_true",
        help=(
            "Grade every submission in the submissions file. Currently the only mode: "
            "accepted so the batch intent is explicit at the call site."
        ),
    )
    grade_parser.add_argument(
        "--submissions", default="submissions.txt", metavar="FILE",
        help="Submissions file (default: submissions.txt).",
    )
    grade_parser.add_argument(
        "--key-name", required=True, metavar="NAME",
        help="Name of an EC2 key pair in your account, used to launch each graded instance.",
    )
    grade_parser.add_argument(
        "--key-file", required=True, metavar="PATH",
        help="Path to the matching private key (.pem) for SSH.",
    )
    grade_parser.add_argument(
        "--machine", metavar="NAME",
        help=(
            "Which capturable machine's grading_checks to run. Only needed when a lab "
            "marks more than one machine capturable, since a submitted AMI does not say "
            "which one it came from."
        ),
    )
    grade_parser.add_argument(
        "--instance-type", default="t3.micro", metavar="TYPE",
        help="Instance type for graded instances (default: t3.micro).",
    )
    grade_parser.add_argument(
        "--allowed-cidr", metavar="CIDR",
        help="CIDR allowed to SSH to graded instances. Defaults to your current public IP.",
    )
    grade_parser.set_defaults(func=cmd_grade)

    destroy_parser = subparsers.add_parser(
        "destroy",
        help="Tear down the deployed lab",
        description=(
            "Destroy all AWS resources provisioned by the last deploy: EC2 instances,\n"
            "VPC, subnets, security groups, and the internet gateway.\n"
            "\n"
            "The S3 state bucket is NOT deleted (it may be reused by future deployments).\n"
            "This deploy's WireGuard config file and deploy-summary.json ARE deleted — the\n"
            "tunnel they describe no longer exists once the gateway is gone.\n"
            "Captured Images are NOT deleted: capture is a separate action from destroy\n"
            "and a submitted image must outlive the lab it came from."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    destroy_parser.add_argument(
        "--lab",
        metavar="NAME",
        help=(
            "Lab name to destroy — overrides the locally tracked current lab. "
            "Required in CI contexts where .current-lab won't exist (a fresh checkout "
            "has no memory of a prior deploy run)."
        ),
    )
    destroy_parser.set_defaults(func=cmd_destroy)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
