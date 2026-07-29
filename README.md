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

This repo is not deployed from directly — a lab's own repo (e.g. `raon-cibear-pivoting-lab`) carries a thin GitHub Actions workflow that calls into this repo's reusable `deploy.yml`/`destroy.yml`. The commands below are for the educator working locally: building images, sharing them, and scaffolding new labs.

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

## Lab definition format

A lab definition is a YAML file describing a gateway, a network, and a list of machines — it lives in a lab's own repo, at `labs/<lab-name>.yaml`, not in this repo. Each machine names its image in exactly one of three ways:

| Field     | Description                                                              |
|-----------|---------------------------------------------------------------------------|
| `image`   | A lab image built by `cli.py build`, resolved via `image-registry.yaml`  |
| `base_os` | A stock vendor image from `images/base-os.yaml`, resolved at deploy time |
| `ami_id`  | A literal AMI ID — an escape hatch                                       |

Other per-machine fields: `name`, `enabled`, `instance_type`, `subnet` (`public` or `private`), `open_ports`, `os_family`, and `guac_protocol` (`ssh`, `vnc`, or `rdp`).

```yaml
name: webapp-pentest-lab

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
    subnet: private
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
  - role: docker-app
    app_image: bkimminich/juice-shop
    app_ports: [3000]
```

## How it works

Each lab definition is resolved by `cli.py` into a single structured Terraform variable — Terraform only ever sees resolved AMI IDs, never image names. Terraform provisions a VPC with public and private subnets, a gateway EC2 instance running WireGuard and Guacamole, and one EC2 instance per enabled machine. Terraform state is stored in an S3 bucket named after the AWS account, with one state file per lab so multiple lab definitions can coexist.

`deploy.yml` and `destroy.yml` in `.github/workflows/` are **reusable workflows**: a lab repo's own thin workflow checks them out via `uses:` and passes its lab name and AWS credentials through. Because `cli.py` resolves `labs/` relative to its own location, the reusable workflow stages the calling repo's lab YAML into this repo's `labs/` directory at runtime rather than teaching `cli.py` a second path convention.
