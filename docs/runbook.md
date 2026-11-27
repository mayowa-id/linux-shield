# Operations runbook

## Stage 1 — Provision the Windows lab VM

1. Download the **RHEL 9 x86_64 DVD ISO** from [Red Hat Developer](https://developers.redhat.com/products/rhel/download). Compare the published SHA-256 with `Get-FileHash -Algorithm SHA256 -LiteralPath '<path-to-iso>'` in PowerShell.
2. On Windows Pro, open **Hyper-V Manager**. If it is missing, enable **Hyper-V** in **Turn Windows features on or off** with administrator access, then restart when convenient. [Microsoft Hyper-V setup](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/get-started/Install-Hyper-V)
3. Create a Generation 2 VM named `linuxshield-rhel9` with two virtual CPUs, 3 GB RAM, a dynamically expanding 30 GB virtual disk, and the **Default Switch** if available. Use no inbound port forwarding. Attach the ISO and select the **Microsoft UEFI Certificate Authority** Secure Boot template for the Linux guest.
4. Open the VM console, boot the ISO, choose **Minimal Install**, and create a non-root administrative account. After installation, boot from the virtual disk and confirm `cat /etc/redhat-release` reports RHEL 9.
5. Record the guest IPv4 address and interface from `ip -br -4 address`. Take a checkpoint from Hyper-V Manager and confirm you can still sign in through the console.

The VM is ready for the next stage when it boots into RHEL 9, has a private IPv4 address, and has a working console and checkpoint.

## Stage 2 — Prepare access and the controller

1. Provision a RHEL 9 VM with a private IPv4 address. Verify login through its hypervisor console and create a snapshot.
2. Configure a non-root lab administrator with an SSH key and noninteractive sudo. Place the private key on the Linux controller. Compare the guest SSH host key fingerprint from the console before saving the host key in the controller's known_hosts.
3. Ensure sshd and firewalld are running. Use firewall-cmd --get-active-zones to identify the management interface and zone. Allow the standard SSH service at runtime and permanently. SELinux must be enforcing or permissive.
4. Install Ansible on the Linux controller. LinuxShield uses ansible-core built-in modules. The RHEL guest uses its system Python. Install Lynis separately if you want its audit findings.
5. Copy inventory/hosts.example.yml to inventory/hosts.yml. Set the address, account, key path, zone, and interface. Set linuxshield_console_ready to true after confirming console access. Leave linuxshield_remove_service empty unless you intentionally added an unused service for the demo.
6. Confirm direct SSH and sudo with your configured key. Use the same key path, account, and address as the inventory.

   ```bash
   ssh -F /dev/null -o ControlPath=none -o IdentitiesOnly=yes \
     -o BatchMode=yes -o StrictHostKeyChecking=yes \
     -i ~/.ssh/linuxshield_lab labadmin@192.0.2.10 'sudo -n true'
   ```

   Replace the example address and account with your lab values. SSH readiness is checked separately from the six baseline controls.

## Stage 3 — Run the change window

Run audit, plan, apply, and verify in the order shown in the README. Review the plan and the management-zone observations before applying. The plan runs read-only preflight and produces proposed work from observed values. It cannot test a reload or new SSH session against a change that has yet to be made.

Apply stores a root-restricted manifest in /var/lib/linuxshield before updating managed settings. Use the change ID in the apply report when rolling back. Roll back changes in reverse order and avoid editing managed settings during the window. The Bash wrapper locks each host on the controller, and the baseline engine independently locks each target mutation. Coordinate with other operators across controllers.

A successful rollback reports restored=true. The baseline may then show failed controls where the previous configuration differed. Compare the restored state against the pre-change report. Keep console access available until verification finishes.

## Seed repeatable lab drift

On the disposable guest, use the console to run `sudo setenforce 0` and `chmod 0644 ~/.ssh/authorized_keys` as the lab administrator. On a fresh VM, the managed SSH drop-in should also be absent. This gives the first run visible changes without requiring a password-enabled SSH daemon. If testing firewall cleanup, add an unused predefined service to both runtime and permanent state in the management zone, then set `linuxshield_remove_service` to that service. Keep the VM private and retain the snapshot.

## Recover through the console

1. Open the VM console if fresh SSH fails or the controller reports unreachable. Record the change ID from the run output or inspect /var/lib/linuxshield as root.
2. Review the saved manifest and service status. Check sshd -t and firewall-cmd --get-active-zones. Restore the approved management path before resuming remote automation.
3. If SSH is reachable and the current managed state matches the completed apply manifest, use the rollback command. If a mutation was interrupted or state differs from the manifest, review the changes at the console and use the pre-change VM snapshot to recover this disposable guest.
4. Repeat audit and fresh key-only access checks after recovery. Save sanitized results for the demo.

The manifest contains previous file contents and metadata. Treat it and full controller logs as private operational data.
