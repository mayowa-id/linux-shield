# Lab acceptance and demo

Record the RHEL release, ansible-core version, test date, and baseline ID with your evidence. Each row is a lab check to perform.

| Test | Expected result |
| --- | --- |
| Run audit twice | Six control results per run. Managed settings stay unchanged. |
| Run plan on seeded lab drift | The report lists prospective work. Runtime and permanent settings stay unchanged. |
| Apply | The intended controls pass and the fresh administrative SSH test succeeds. |
| Apply again | The baseline engine reports changed=false. Controller report creation is accounted for separately. |
| Introduce controlled permission drift and reapply | Audit detects it and the role repairs it. |
| Exercise SSH validation with an invalid staged policy on the disposable VM | The daemon configuration check fails before reload and the original file is restored. Use a temporary lab copy of the project for this drill. |
| Supply an incorrect management interface | Apply stops before host configuration changes. |
| Roll back the original change after reverting subsequent changes | The saved pre-change state is reproduced and administrative access works. |
| Reapply and reboot | Verify confirms persistent firewall and SELinux state plus SSH access. |
| Audit with Lynis present and absent | Baseline results remain independent. Lynis reports the finding excerpt or a skipped status. |
| Recover a snapshot through the console | The restored VM boots and its original administrative SSH path works. |

## Two-minute recording

Show a control failing in the initial audit, the plan, the first apply, a fresh key-authenticated admin connection, a second apply with zero managed changes, and the rollback verification. Publish a sanitized set of corresponding reports. Review hostnames, addresses, usernames, key paths, Lynis findings, and log excerpts before publishing.
