# raon-cibear-lab-__LAB_NAME__

TODO: one-line description of this lab — see `labs/__LAB_NAME__.yaml` for the full definition.

This repo is deliberately minimal: the lab definition plus thin GitHub Actions workflows that call into [`raon-cibear-engine`](https://github.com/htkelly/raon-cibear-engine), which does the actual provisioning. It exists to be templated — click **"Use this template"** above to create your own copy, then follow the deployer app your educator points you to.

To deploy, capture, or destroy manually instead of through the deployer app, this repo's workflows can be run directly from the Actions tab, once `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and `AWS_SESSION_TOKEN` are set as repository secrets.

| Workflow | What it does |
| --- | --- |
| `deploy.yml` | Provisions the lab and reports the gateway IP, Guacamole URL, and Lab Password |
| `capture.yml` | Turns this lab's capturable machine(s) into AMIs and shares them with the educator for grading |
| `destroy.yml` | Tears down everything the deploy created |
