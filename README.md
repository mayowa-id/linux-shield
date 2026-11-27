# LinuxShield

Audit, harden, verify, and roll back one RHEL 9 lab server over SSH.

- [Baseline controls](docs/baseline.md)
- [Lab setup, operations, and recovery](docs/runbook.md)
- [Acceptance checks and demo](docs/demo.md)

Run from a Linux Ansible controller. On Windows, use WSL and keep the inventory and reports in a Linux filesystem if the Windows mount cannot enforce Unix permissions.

    cp inventory/hosts.example.yml inventory/hosts.yml
    bash scripts/linuxshield audit --limit rhel9-lab
    bash scripts/linuxshield plan --limit rhel9-lab
    bash scripts/linuxshield apply --limit rhel9-lab
    bash scripts/linuxshield verify --limit rhel9-lab
    bash scripts/linuxshield rollback --limit rhel9-lab --run-id CHANGE_ID

Configure and test the lab using the runbook before applying. Add --lynis to audit to capture Lynis findings when installed. Each CLI run records its Ansible log and, when available, its JSON report under .linuxshield/. The apply report contains the change ID needed for rollback.

## Validation status

The repository includes the lab acceptance procedure. Publish captured evidence after running it against the RHEL VM.
