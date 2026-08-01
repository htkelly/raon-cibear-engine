# raon-cibear-engine

The CLI (`cli.py`) and Terraform that provision raon-cibear lab environments on AWS — shared by every lab, so a lab's own repo only ever needs to carry its lab definition, not a copy of this tool.

Lab machines sit in a private subnet with no direct internet access, reached through a gateway running WireGuard (VPN) and Guacamole (browser-based desktop and terminal access).

## Prerequisites

- **AWS account** with credentials configured (`aws configure` or the `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_DEFAULT_REGION` environment variables)
- **Terraform** ≥ 1.0 installed and on your `PATH` — [install guide](https://developer.hashicorp.com/terraform/install)
- **Packer** — only needed to build lab images, not to deploy them
- **Python 3.8+**
- Python dependencies:

```bash
pip install -r requirements.txt
```

## Images and regions

Lab machines run from images built ahead of time, so a deployed machine is fully configured at first boot and nothing is installed at deploy time. Two kinds exist:

- **Lab images** — built by `cli.py build` from a manifest in `images/`, recorded in `image-registry.yaml`. These are custom AMIs and are **region-specific**; the registry records which region and which AWS account they belong to.
- **Stock images** — named by base OS (`base_os: ubuntu-22.04`) and resolved fresh from the vendor at deploy time, for machines needing no customisation. These work in any region.

Lab images are **private to the account that built them**. Deploying from any other AWS account requires them to be shared first — see [Sharing images](#sharing-images).

## Usage

This repo is not deployed from directly — a lab's own repo (e.g. `raon-cibear-lab-pivoting`) carries a thin GitHub Actions workflow that calls into this repo's reusable `deploy.yml`/`capture.yml`/`destroy.yml`. The commands below are for the educator working locally: scaffolding new labs, building images, sharing them, and grading what comes back.

### Scaffold a new lab

```bash
python cli.py new-lab forensics          # creates ../lab-forensics
python cli.py new-lab forensics --path ~/work
```

Creates a complete, independent lab repo on disk from `lab-generic.yaml` and `lab-template/`: one lab definition plus the thin deploy/capture/destroy workflows. It runs `git init` but makes no commit, and **does not touch GitHub** — pushing and marking the repo as a template are deliberate steps you take yourself.

From then on the lab is edited in its own repo. There is no central copy of it here to keep in sync.

The lab's name carries no `-lab` suffix — the lab is `forensics`, the folder is `lab-forensics/`, and the GitHub repo is `raon-cibear-lab-forensics`.

### Build lab images

```bash
python cli.py build                    # build every image in images/
python cli.py build --image lab-web    # build just one
```

Each image is described by a manifest in `images/` naming a base OS and a list of Ansible roles; all of them share one generic Packer template. Resulting AMI IDs are written to `image-registry.yaml`, so lab definitions referencing an image by name need no editing after a build.

### Sharing images

Lab images are private, so every AWS account that will deploy them must be granted launch access first:

```bash
python cli.py share-image --all --accounts cohort.txt          # a whole cohort
python cli.py share-image --image lab-web --account-id 123456789012
```

Copy `cohort.txt.example` to `cohort.txt` and fill in student account IDs. `cohort.txt` is gitignored — it identifies individual students. Re-run after rebuilding an image: a rebuild produces a new AMI shared with nobody, and `build` warns when that has happened.

The same command works in reverse for a student sharing a completed image back to an educator for grading.

### Grading submitted images

A student submits work by pressing **Capture & share** in the deployer app, which runs this repo's reusable `capture.yml`. That turns each machine marked `capturable: true` into a one-off AMI and shares it with the lab's `grading_account_id`. Captured images are deliberately *not* added to `image-registry.yaml` — a submission is not a reusable lab image — and they survive a later `destroy`.

To grade a batch of them:

```bash
python cli.py grade --lab pivoting --all \
    --submissions submissions.txt \
    --key-name grading-key --key-file ~/grading-key.pem
```

Each submission is launched as a temporary instance in your own account, each `grading_checks` command is run over SSH, and exit code 0 is a pass. Every instance is terminated once its checks have run, and one broken submission is reported and skipped rather than aborting the batch.

Authentication uses **your own EC2 keypair**, not the student's Lab Password — that is generated per-deployment and you have no reliable way to know it.

`submissions.txt` is one `<ami-id> <student identifier>` per line, `#` for comments. It is gitignored: it identifies individual students.

```
ami-0123456789abcdef0   s1234567
ami-0fedcba9876543210   s7654321   # resit
```

## Lab definition format

A lab definition is a YAML file describing a gateway, a network, and a list of machines — it lives in a lab's own repo, at `labs/<lab-name>.yaml`, not in this repo. Each machine names its image in exactly one of three ways:

| Field     | Description                                                              |
|-----------|---------------------------------------------------------------------------|
| `image`   | A lab image built by `cli.py build`, resolved via `image-registry.yaml`  |
| `base_os` | A stock vendor image from `images/base-os.yaml`, resolved at deploy time |
| `ami_id`  | A literal AMI ID — an escape hatch                                       |

Other per-machine fields: `name`, `enabled`, `instance_type`, `open_ports`, `os_family` (`linux` or `windows`), and `guac_protocol` (`ssh`, `vnc`, `rdp`, or `none`).

### Every lab machine is private

There is no per-machine subnet choice. Lab machines always run in the private subnet, which has no route to or from the internet; **the gateway is the only instance this project ever places in the public subnet**. Lab machines are frequently and deliberately vulnerable, and isolating them was a requirement from the educator focus group rather than a default — so it is not something a lab definition can opt out of. A `subnet:` field on a machine is rejected at validation.

To make one machine reachable only via another — a jump host, a segmented target — use `ingress_from`:

```yaml
  - name: internal-target
    image: lab-internal-target
    open_ports: [22, 445]
    guac_protocol: none          # required, see below
    ingress_from: [jump]         # only the jump host may connect
```

`ingress_from` narrows a machine's security group to the named machines' addresses. That necessarily excludes the gateway too, so such a machine has no reachable Guacamole connection and must declare `guac_protocol: none` — getting to it is the exercise. Declaring anything else is rejected rather than publishing a connection that could never work.

Two optional per-machine fields drive capture and grading, plus one optional top-level field:

| Field | Where | Description |
|---|---|---|
| `grading_account_id` | top level | The educator's 12-digit AWS account, quoted. Where captured images are shared. |
| `capturable` | per machine | Marks the machine whose disk state is the student's submitted work. |
| `grading_checks` | per machine | Shell commands run over SSH when grading; exit 0 is a pass. |

```yaml
grading_account_id: "012345678901"   # quote it, or a leading zero is lost

machines:
  - name: attacker
    # ...
    capturable: true
    grading_checks:
      - test -f /home/ubuntu/flag.txt              # bare command
      - name: dvwa reached                          # or a named form
        command: grep -q 'dvwa' /home/ubuntu/notes.txt
```

Marking a machine `capturable` without a `grading_account_id` is rejected at deploy time: a submission with nowhere to go is exactly the failure that field exists to prevent.

### Windows machines

A single standalone Windows machine works (`base_os: windows-2022`, `os_family: windows`, `guac_protocol: rdp`). Its Lab Password is delivered by `terraform/machine-userdata.ps1.tpl`, and Guacamole's RDP connection is given credentials so the session logs straight in.

Two things to know: Windows Server 2022 needs `t3.small` (on `t3.micro`'s 1GiB an RDP desktop is unusable), and Windows instances carry a licence cost the Linux machines don't — which is why the Windows machine in `lab-generic.yaml` ships `enabled: false`. A domain controller is not supported yet.

```yaml
name: webapp-pentest

gateway:
  base_os: ubuntu-22.04
  instance_type: t3.micro

network:
  vpc_cidr: 10.0.0.0/16
  public_subnet_cidr: 10.0.1.0/24
  private_subnet_cidr: 10.0.2.0/24

machines:
  - name: web
    enabled: true
    image: lab-web
    instance_type: t3.micro
    open_ports: [22, 80]
    os_family: linux
    guac_protocol: ssh
```

The Lab Password is **not** authored here — it is generated fresh on every deploy and printed by `deploy` and `status`.

## Image manifest format

Image manifests live in `images/` as YAML files. Adding an image means adding a file; adding a base operating system means adding an entry to `images/base-os.yaml`.

```yaml
description: >
  Web target: Ubuntu 22.04 running DVWA on a LAMP stack.

base_os: ubuntu-22.04

roles:
  - base
  - lamp
  - dvwa
```

Roles are Ansible roles from `packer/ansible/roles/`, applied in order. The list uses Ansible's own role syntax, so a role taking parameters uses the mapping form:

```yaml
roles:
  - base
  - role: flag
    flag_path: /root/flag.txt
    flag_content: "raon-cibear{example}"
```

## Role catalog

These are the reusable components a lab is composed from. **Composing them is a data change** — writing a new manifest and listing roles. You do not write Packer HCL or Ansible to build a new kind of machine; you only write a role when you need a capability the catalog doesn't have.

| Role | What it does | Parameterised |
| --- | --- | --- |
| `base` | Baseline prep every Debian-family image needs. **List first.** | — |
| `xfce-desktop` | XFCE over VNC, for machines a student works *from* | — |
| `lamp` | Apache + MariaDB + PHP. List before any PHP app role | — |
| `dvwa` | Damn Vulnerable Web Application, pre-initialised. Needs `lamp` | — |
| `pentest-tools` | Offensive toolset (Metasploit, nmap, sqlmap, ZAP, …) | — |
| `parrot-tools` | ParrotOS's own toolset from their APT repo. Debian only | — |
| `forensic-tools` | Baseline forensics toolset (sleuthkit, volatility3, plaso, …) | — |
| `flag` | Drops a marker file for `grading_checks` to test | path, content, owner, mode |
| `vulnerable-ssh` | A guessable SSH account, optionally with sudo or a planted key | user, password, sudo, key |
| `weak-smb-share` | Unauthenticated Samba share with planted files | share name, path, files |
| `pivot-foothold` | Tunnelling tools + handover notes, for a jump host | user, packages, note |
| `incident-artifacts` | Traces of a simulated intrusion: persistence, auth trail, staged data | date, account, attacker IP, paths |
| `log-noise` | Weeks of ordinary auth/web activity so an incident isn't the only thing in the logs | days, volume, users, IPs |

Each role's `defaults/main.yml` documents its parameters. Some notes that aren't obvious:

- **Order matters.** `base` first; `lamp` before `dvwa`; `log-noise` before `incident-artifacts`, so the intrusion is layered on top of existing history rather than sitting at the end of every file.
- **`vulnerable-ssh` and `weak-smb-share` are deliberately weak.** Every lab machine is in the private subnet, so they are never internet-facing — that isolation is what makes them safe to use at all, and it is why the subnet is not a per-machine choice.
- **Every role above is Linux-only** (Debian-family: `apt`, `systemd`). Windows images can be built and customised — see below — but no Windows role exists yet.
- **`flag` is the bridge to grading.** Write a flag at a known path, then test that path from `grading_checks` in the lab definition.
- **`incident-artifacts` plants an inert payload.** It writes a marker file and exits — nothing beacons, encrypts, or damages anything. Finding the persistence mechanism is the exercise; a functional implant would teach no more.

### Adding a role

Create `packer/ansible/roles/<name>/tasks/main.yml`, plus `defaults/main.yml` if it takes parameters, and list it in a manifest. Nothing else registers it. Syntax-check before a build — it's much cheaper than discovering a typo 15 minutes into one:

```bash
cd packer/ansible && ansible-playbook --syntax-check <a playbook listing your role>
```

### Building Windows images

Windows images go through the same manifest-and-roles pipeline as Linux ones — `base_os: windows-2022` in a manifest is all that selects it. `cli.py` reads the base OS's `communicator` and switches the whole build accordingly: a separate Packer source using WinRM, a `user_data` bootstrap that opens WinRM on the build instance, a generated playbook without `become` (Ansible's Windows become needs explicit configuration and fails without it), and a mandatory `sysprep` step before capture.

That last one is not optional and is worth understanding: an AMI captured from a Windows instance that has not been generalised retains the build-time Administrator password, and EC2Launch will not reliably run `user_data` on instances derived from it. Since a deployed Windows machine gets its Lab Password from `user_data` (`terraform/machine-userdata.ps1.tpl`), skipping sysprep produces an image that builds cleanly and then cannot be logged into.

Before the first Windows build:

```bash
pip install pywinrm
ansible-galaxy collection install ansible.windows
```

A Windows manifest must also override two defaults that are Linux figures — `root_volume_size_gb: 30` or more (Packer cannot shrink below the source AMI's 30GB snapshot) and `instance_type: t3.small` or larger. `images/base-os.yaml` documents both.

Windows roles use `ansible.windows.win_*` modules rather than `apt`/`systemd`; none exist yet, so the first Windows manifest will need one written alongside it.

**Untested.** No image manifest names `windows-2022` yet, so this path has never been through a real build. The Linux path is the one in daily use.

## Example labs

Three labs ship as worked examples, deliberately different in kind rather than variations on one shape:

| Lab | Shape | Demonstrates |
| --- | --- | --- |
| `webapp-pentest` | Flat, attacker + DVWA target | The simplest offensive lab — copy this one first |
| `pivoting` | Public jump host → segmented internal target | `ingress_from` network segmentation; multi-hop access |
| `incident-response` | Investigator desktop + compromised host | Defensive framing; capture-and-share and grading end to end |

## How it works

Each lab definition is resolved by `cli.py` into a single structured Terraform variable — Terraform only ever sees resolved AMI IDs, never image names. Terraform provisions a VPC with public and private subnets, a gateway EC2 instance running WireGuard and Guacamole, and one EC2 instance per enabled machine. Terraform state is stored in an S3 bucket named after the AWS account, with one state file per lab so multiple lab definitions can coexist.

`deploy.yml`, `capture.yml`, and `destroy.yml` in `.github/workflows/` are **reusable workflows**: a lab repo's own thin workflow checks them out via `uses:` and passes its lab name and AWS credentials through. Because `cli.py` resolves `labs/` relative to its own location, each reusable workflow stages the calling repo's lab YAML into this repo's `labs/` directory at runtime rather than relying on any assumption about where the calling repo lives on disk.

Running `cli.py` directly against a Lab Repo (as in local hub development, see `TESTING.md`) has no such staging step. `load_lab()` falls back to `../lab-<name>/labs/<name>.yaml`, the sibling layout the hub colocates repos in (ADR 0017) — a convenience specific to that one on-disk arrangement, absent (and harmlessly unused) anywhere else `cli.py` runs.

Every deploy is given a **Deployment ID** — a short random code identifying that specific run, distinct from the lab name, which only says which definition was used. It names the WireGuard config (`lab-<deployment-id>.conf`, so a redeploy no longer collides with the tunnel already imported into a student's WireGuard client) and names captured images after the deployment they came from. It is reported in `deploy-summary.json` and by `cli.py status`.
