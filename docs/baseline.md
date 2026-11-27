# RHEL 9 baseline

Baseline ID: linuxshield-rhel9-v1.

| ID | Desired state | Verification |
| --- | --- | --- |
| SSH-01 | Root SSH login is disabled. | Evaluate PermitRootLogin with sshd -T for root in the lab connection context. |
| SSH-02 | Public key authentication is enabled. Password and keyboard-interactive authentication are disabled. | Evaluate sshd -T for the administrator. Apply and verify also open a fresh key-only SSH session and exercise noninteractive sudo. |
| SEL-01 | SELinux is enforcing now and after reboot. | Compare getenforce and the SELINUX setting. The acceptance procedure includes a reboot. |
| FW-01 | firewalld is active and enabled. The configured management interface is in the declared zone. SSH is allowed at runtime and permanently. | Query systemd and both firewalld scopes. If configured, remove the single declared lab service from both scopes. |
| PERM-01 | The managed SSH drop-in is root-owned with mode 0644. | Inspect the file type, owner, group, and mode. |
| PERM-02 | The lab admin owns the .ssh directory and authorized_keys file, with modes 0700 and 0600. | Resolve the local account and inspect the two paths. |

The firewall report lists services, ports, rich rules, and forwarding rules in the management zone for operator review. Unmanaged rules and other zones are outside the pass criteria. The project baseline is independent of Lynis results.

The lab uses direct IPv4 SSH on TCP 22, local credentials, standard SELinux labeling, and a running firewalld service. Keep the distribution SSH crypto policy. LinuxShield validates the entire daemon configuration and checks effective settings before reload. Afterward, it proves the administrator can connect using the intended key.
