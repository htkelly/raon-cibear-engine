#!/usr/bin/env python3
# PROTOTYPE — built with the assistance of a coding assistant (Claude).
# This file should not be considered as independent work by the student.
#
# CLI entry point for the lab-deploy tool.
# Provides five subcommands:
#   build        — build custom lab machine AMIs using Packer + Ansible
#   share-image  — share a built AMI with another AWS account
#   deploy       — provision lab infrastructure on AWS using Terraform
#   status       — print the current state of a deployed lab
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
import subprocess
import sys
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


# Word list for generate_lab_password(). Short, common, unambiguous-to-type
# words only — no lookalikes, no punctuation — since students type this
# password into several browser-rendered login prompts (SSH, VNC, RDP,
# Guacamole), not just paste it.
LAB_PASSWORD_WORDS = [
    "raven", "forest", "meadow", "cobalt", "granite", "willow", "harbor", "canyon", "tundra", "copper",
    "maple", "cedar", "otter", "falcon", "badger", "desert", "glacier", "horizon", "lagoon", "orchid",
    "summit", "boulder", "ember", "frost", "thistle", "heron", "juniper", "lantern", "marsh", "nectar",
    "olive", "pebble", "quartz", "ridge", "sable", "timber", "umber", "valley", "walnut", "amber",
    "birch", "cliff", "dune", "echo", "fern", "grove", "haven", "islet", "jade", "kelp",
    "lark", "moss", "nook", "opal", "pine", "quill", "reed", "slate", "teal", "vale",
    "wren", "yew", "alder", "brook", "clover", "delta", "elm", "gale", "hollow", "ivy",
    "jasper", "knoll", "lilac", "mesa", "nimbus", "oak", "prairie", "quail", "rowan", "spruce",
    "thicket", "umbra", "vista", "wisp", "yarrow", "basalt", "chestnut", "dusk", "ferry", "gulf",
    "hazel", "inlet", "jetty", "karst", "loam", "cove", "drift", "flint", "gable", "spire",
]


def generate_lab_password():
    """Generate a fresh Lab Password: three words and a two-digit suffix.

    Used as the shared secret across every machine in a lab (OS login, VNC,
    RDP, and the Guacamole web login) — a passphrase rather than random hex
    because students type this directly into several browser-rendered login
    prompts, where copy/paste is often unreliable.
    """
    words = [secrets.choice(LAB_PASSWORD_WORDS) for _ in range(3)]
    suffix = f"{secrets.randbelow(100):02d}"
    return "-".join(words) + f"-{suffix}"


def get_current_ip():
    """Return the deployer's current public IP as a /32 CIDR string.

    Used to restrict gateway access to the deployer's IP only, so the VPN and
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
        subnet = m.get("subnet", "private")
        if subnet not in ("public", "private"):
            print(
                f"Error: machine '{m['name']}' has invalid subnet value '{subnet}' — must be 'public' or 'private'",
                file=sys.stderr,
            )
            sys.exit(1)
        validate_image_ref(m, f"machine '{m['name']}'")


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


def write_tfvars(lab, amis, usernames, lab_password, gateway_allowed_cidrs, wg_server_private, wg_server_public, wg_client_private, wg_client_public):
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
                    # Default subnet to "private" so existing lab YAMLs without
                    # this field continue to work without modification.
                    "subnet": m.get("subnet", "private"),
                    "open_ports": [int(p) for p in m["open_ports"]],
                    "os_family": m.get("os_family", "linux"),
                    # Default guac_protocol to rdp for Windows, ssh for everything else.
                    "guac_protocol": m.get("guac_protocol", "rdp" if m.get("os_family") == "windows" else "ssh"),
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


def generate_playbook(image_name, manifest, path):
    """Write the throwaway playbook Packer runs for one image build.

    The manifest's roles list is written through verbatim: it is already
    Ansible's own role syntax, including the mapping form for parameterised
    roles, so nothing here has to interpret or translate it (ADR 0009).
    """
    roles = manifest.get("roles") or []
    if not roles:
        print(f"Error: image '{image_name}' has no roles in its manifest.", file=sys.stderr)
        sys.exit(1)
    play = {
        "name": f"Build {image_name}",
        "hosts": "all",
        "become": True,
        "roles": roles,
        # Shared cleanup every Debian-family image wants. Guarded rather than
        # unconditional so it stays harmless if a non-apt base OS is added.
        "post_tasks": [
            {
                "name": "Clean apt cache",
                "ansible.builtin.apt": {"clean": True},
                "when": 'ansible_os_family == "Debian"',
            }
        ],
    }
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

    for name in to_build:
        manifest = images[name]
        base = catalog[manifest["base_os"]]
        generate_playbook(name, manifest, GENERATED_PLAYBOOK)

        # Remove any manifest from a previous build so a Packer failure can't
        # leave a stale AMI ID to be misread as this build's result.
        if os.path.exists(packer_manifest):
            os.remove(packer_manifest)

        roles = ", ".join(role_display_name(r) for r in manifest["roles"])
        print(f"\nBuilding {name} — {manifest['base_os']}, roles: {roles} (15-20 minutes)\n")
        result = subprocess.run(
            [
                "packer", "build",
                "-var", f"region={region}",
                "-var", f"image_name={name}",
                "-var", f"image_description={(manifest.get('description') or '').strip()}",
                "-var", f"base_ami_owner={base['owner']}",
                "-var", f"base_ami_filter={base['filter']}",
                "-var", f"communicator={base.get('communicator', 'ssh')}",
                "-var", f"username={base['username']}",
                "-var", f"instance_type={manifest.get('instance_type', 't3.micro')}",
                "-var", f"root_device_name={base['root_device_name']}",
                "-var", f"root_volume_size_gb={manifest.get('root_volume_size_gb', 8)}",
                "-var", f"playbook_file={GENERATED_PLAYBOOK}",
                "-var", f"roles_path={os.path.join(PACKER_DIR, 'ansible', 'roles')}",
                "generic.pkr.hcl",
            ],
            cwd=PACKER_DIR,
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
    snapshot_ids = [
        bdm["Ebs"]["SnapshotId"] for bdm in image.get("BlockDeviceMappings", []) if "Ebs" in bdm
    ]

    # Sharing state is per-AMI: if this image has been rebuilt since the last
    # share, previously-shared accounts do not carry over to the new AMI.
    record = sharing.setdefault(image_name, {"ami_id": ami_id, "accounts": []})
    if record.get("ami_id") != ami_id:
        record["ami_id"] = ami_id
        record["accounts"] = []

    successes, failures = 0, []
    for account_id in account_ids:
        try:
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

    print("Initialising Terraform...")
    bucket, region = ensure_state_bucket()
    if lab.get("ssh_key_name"):
        validate_key_pair(lab["ssh_key_name"], region)
    terraform_init(bucket, region, lab["name"])

    print("Resolving machine images...")
    amis, registry = resolve_lab_amis(lab, region)
    usernames = resolve_lab_usernames(lab)
    preflight_image_access(amis, registry, region)

    write_tfvars(lab, amis, usernames, lab_password, allowed_cidrs, wg_server_private, wg_server_public, wg_client_private, wg_client_public)

    print("Applying Terraform configuration (this may take a few minutes)...\n")
    run(["terraform", "apply", "-auto-approve"], capture_stderr=True)

    set_current_lab(args.lab)

    print("\nDeployment complete.")
    _print_outputs(wg_client_private=wg_client_private, wg_server_public=wg_server_public, lab_password=lab_password)


def cmd_status(_args):
    """Print the current state of the deployed lab from Terraform outputs."""
    lab_name = get_current_lab()
    if not lab_name:
        print("No lab is currently deployed.")
        return

    bucket, region = ensure_state_bucket()
    terraform_init(bucket, region, lab_name)

    result = subprocess.run(
        ["terraform", "output", "-json"],
        cwd=TERRAFORM_DIR,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if result.returncode != 0 or not result.stdout.strip() or result.stdout.strip() == b"{}":
        print("No lab is currently deployed.")
        return

    try:
        outputs = json.loads(result.stdout)
    except json.JSONDecodeError:
        print("No lab is currently deployed.")
        return

    if not outputs:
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
    summary_path = os.path.join(os.path.dirname(__file__), "deploy-summary.json")
    if os.path.exists(summary_path):
        os.remove(summary_path)
    clear_current_lab()
    print("\nLab destroyed successfully.")


def _print_outputs(outputs=None, wg_client_private=None, wg_server_public=None, lab_password=None):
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

    print(f"  Gateway:       {gateway_ip}")
    print(f"  Guacamole:     {guacamole_url}  (student / {lab_password})")
    print(f"  Lab password:  {lab_password}  (also used for SSH, VNC, and RDP logins)")
    print("  Note: gateway may take 3-5 minutes to finish initialising")
    print()

    for name, m in sorted(machines.items()):
        subnet_label = m.get("subnet", "private")
        print(f"  {name}  [{subnet_label} subnet]")
        print(f"    Instance ID: {m['instance_id']}")
        print(f"    Private IP:  {m['private_ip']}")
        if m.get("public_ip"):
            print(f"    Public IP:   {m['public_ip']}")
        if m.get("os_family") == "windows":
            print("    Note: Windows RDP is non-functional — machine-userdata.sh.tpl is bash-only")
            print("    and cannot deliver the Lab Password to a Windows instance yet.")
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

    if wg_config:
        # Always write to "lab-gw.conf" — Linux interface names are limited to 15
        # characters, and lab names can exceed that limit.
        conf_path = os.path.join(os.path.dirname(__file__), "lab-gw.conf")
        with open(conf_path, "w") as f:
            f.write(wg_config)
        print("  WireGuard config written to: lab-gw.conf")
        print("  Import it into the WireGuard app to connect to the lab network.")
        print()

    if key_name and machines:
        print(f"  SSH (via WireGuard): ssh -i {key_name}.pem ubuntu@<private-ip>")

    # Structured summary alongside the human-readable output above. Written so
    # callers that can't read stdout — e.g. a CI job's artifact upload step —
    # have a machine-readable way to get the same information.
    summary = {
        "gateway_ip": gateway_ip,
        "guacamole_url": guacamole_url,
        "lab_password": lab_password,
        "ssh_key_name": key_name,
        "machines": machines,
        "skipped_machines": skipped,
        "wireguard_config_file": "lab-gw.conf" if wg_config else None,
    }
    summary_path = os.path.join(os.path.dirname(__file__), "deploy-summary.json")
    with open(summary_path, "w") as f:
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
            "  python cli.py deploy --lab webapp-pentest-lab\n"
            "  python cli.py deploy --lab pivoting-lab --allowed-cidrs 203.0.113.5/32\n"
            "  python cli.py build --image lab-web\n"
            "  python cli.py share-image --all --accounts cohort.txt\n"
            "  python cli.py share-image --image lab-web --account-id 123456789012\n"
            "  python cli.py status\n"
            "  python cli.py destroy\n"
            "\n"
            "Lab definitions live in the labs/ directory as YAML files.\n"
            "AWS credentials must be configured via environment variables or ~/.aws/credentials.\n"
            "Terraform must be installed and on your PATH."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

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
            "  4. Write a WireGuard client config file (lab-gw.conf) for VPN access\n"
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

    destroy_parser = subparsers.add_parser(
        "destroy",
        help="Tear down the deployed lab",
        description=(
            "Destroy all AWS resources provisioned by the last deploy: EC2 instances,\n"
            "VPC, subnets, security groups, and the internet gateway.\n"
            "\n"
            "The S3 state bucket is NOT deleted (it may be reused by future deployments).\n"
            "The local WireGuard config file (lab-gw.conf) is NOT deleted."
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
