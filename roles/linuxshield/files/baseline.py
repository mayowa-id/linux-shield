"""Observe and transactionally update the supported RHEL 9 lab baseline."""

import base64
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid


BASELINE = "linuxshield-rhel9-v1"
STATE = Path("/var/lib/linuxshield")
DROP_IN = Path("/etc/ssh/sshd_config.d/00-linuxshield.conf")
SELINUX = Path("/etc/selinux/config")
SSHD = "/usr/sbin/sshd"
SSH_POLICY = {
    "PermitRootLogin": "no",
    "PubkeyAuthentication": "yes",
    "PasswordAuthentication": "no",
    "KbdInteractiveAuthentication": "no",
}
SSH_CONFIG = "".join(f"{key} {value}\n" for key, value in SSH_POLICY.items()).encode()


def command(*args, codes=(0,)):
    result = subprocess.run(args, capture_output=True, text=True, timeout=60)
    if result.returncode not in codes:
        detail = result.stderr.strip() or result.stdout.strip()
        raise RuntimeError(f"{args[0]} exited {result.returncode}: {detail}")
    return result.stdout.strip(), result.returncode


def regular(path, optional=False):
    try:
        info = path.lstat()
    except FileNotFoundError:
        if optional:
            return None
        raise
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError(f"Expected a regular, singly linked file: {path}")
    return info


def metadata(info):
    return {"uid": info.st_uid, "gid": info.st_gid, "mode": stat.S_IMODE(info.st_mode)}


def read_file(path, optional=False):
    info = regular(path, optional)
    if info is None:
        return None
    return {
        **metadata(info),
        "data": base64.b64encode(path.read_bytes()).decode("ascii"),
        "context": os.getxattr(path, "security.selinux").rstrip(b"\0").decode(),
    }


def write_file(path, data, uid, gid, mode, context=None):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temporary:
        staged = Path(temporary.name)
        try:
            temporary.write(data)
            temporary.flush()
            os.fchown(temporary.fileno(), uid, gid)
            os.fchmod(temporary.fileno(), mode)
            if context:
                os.setxattr(staged, "security.selinux", context.encode() + b"\0")
            os.fsync(temporary.fileno())
            os.replace(staged, path)
        finally:
            if staged.exists():
                staged.unlink()


def restore_file(path, saved):
    current = read_file(path, optional=True)
    if current == saved:
        return
    if saved is None:
        path.unlink()
    else:
        write_file(path, base64.b64decode(saved["data"]), saved["uid"], saved["gid"],
                   saved["mode"], saved["context"])


def set_metadata(path, desired):
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        descriptor = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        try:
            info = os.fstat(descriptor)
            if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode) and info.st_nlink == 1):
                raise ValueError(f"Unexpected file type or link count: {path}")
            if metadata(info) != desired:
                os.fchown(descriptor, desired["uid"], desired["gid"])
                os.fchmod(descriptor, desired["mode"])
        finally:
            os.close(descriptor)
    finally:
        os.close(parent)


@contextmanager
def transaction():
    STATE.mkdir(mode=0o700, exist_ok=True)
    info = STATE.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError(f"Expected a root-owned mode 0700 directory: {STATE}")
    with (STATE / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def save_manifest(path, manifest):
    write_file(path, (json.dumps(manifest, indent=2) + "\n").encode(), 0, 0, 0o600)


class Baseline:
    def __init__(self, user, zone, interface, remove_service, connection):
        for value in (user, zone, interface):
            if not re.fullmatch(r"[a-zA-Z0-9_.-]+", value) or value.startswith("-"):
                raise ValueError("Invalid account, zone, or interface")
        if remove_service and (
            not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", remove_service)
            or remove_service == "ssh"
        ):
            raise ValueError("Invalid lab firewall service to remove")
        account = pwd.getpwnam(user)
        if account.pw_uid == 0:
            raise ValueError("Configure a non-root administrator")
        self.user = user
        self.account = account
        self.home = Path(account.pw_dir)
        self.ssh_dir = self.home / ".ssh"
        self.keys = self.ssh_dir / "authorized_keys"
        self.zone = zone
        self.interface = interface
        self.remove_service = remove_service
        self.connection = connection.split()
        self.identity = {
            "machine_id": Path("/etc/machine-id").read_text().strip(),
            "user": user, "home": str(self.home), "zone": zone,
            "interface": interface, "remove_service": remove_service,
        }

    def ssh_settings(self, user):
        args = [SSHD, "-T"]
        if len(self.connection) == 4:
            source, _, destination, port = self.connection
            args.extend(["-C", f"user={user},host={source},addr={source},laddr={destination},lport={port}"])
        output, _ = command(*args)
        return dict(line.split(None, 1) for line in output.splitlines() if " " in line)

    def firewall(self, *args, permanent=False, codes=(0,)):
        flags = ["--permanent"] if permanent else []
        return command("firewall-cmd", *flags, f"--zone={self.zone}", *args, codes=codes)

    def allowance(self, service, permanent):
        return self.firewall(f"--query-service={service}", permanent=permanent, codes=(0, 1))[1] == 0

    def enabled(self):
        value, _ = command("systemctl", "is-enabled", "firewalld", codes=(0, 1))
        return value

    def persistent_selinux(self):
        lines = re.findall(r"^SELINUX[ \t]*=[ \t]*(\S+)", SELINUX.read_text(), re.M)
        return lines[0] if len(lines) == 1 else "invalid"

    def permissions(self):
        for directory in (self.home, self.ssh_dir):
            if directory.resolve() != directory or not stat.S_ISDIR(directory.lstat().st_mode):
                raise ValueError(f"Expected a real directory: {directory}")
        return {"directory": metadata(self.ssh_dir.lstat()), "keys": metadata(regular(self.keys))}

    def desired_permissions(self):
        owner = {"uid": self.account.pw_uid, "gid": self.account.pw_gid}
        return {"directory": {**owner, "mode": 0o700}, "keys": {**owner, "mode": 0o600}}

    def audit(self):
        controls = []

        def check(control, expected, observe):
            try:
                observed = observe()
                status = "pass" if observed == expected else "fail"
            except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
                observed, status = str(error), "error"
            controls.append({"id": control, "expected": expected, "observed": observed, "status": status})

        check("SSH-01", "no", lambda: self.ssh_settings("root").get("permitrootlogin"))
        auth = {key.lower(): value for key, value in SSH_POLICY.items() if key != "PermitRootLogin"}

        def authentication():
            settings = self.ssh_settings(self.user)
            return {key: settings.get(key) for key in auth}

        check("SSH-02", auth, authentication)
        check("SEL-01", ["Enforcing", "enforcing"], lambda: [command("getenforce")[0], self.persistent_selinux()])

        def firewall_state():
            active, _ = command("systemctl", "is-active", "firewalld", codes=(0, 3, 4))
            if active != "active":
                return {"active": active, "boot": self.enabled()}
            zone, _ = command("firewall-cmd", f"--get-zone-of-interface={self.interface}")
            state = {"active": active, "boot": self.enabled(), "zone": zone,
                     "runtime_ssh": self.allowance("ssh", False), "permanent_ssh": self.allowance("ssh", True)}
            if self.remove_service:
                state.update(runtime_lab_service=self.allowance(self.remove_service, False),
                             permanent_lab_service=self.allowance(self.remove_service, True))
            return state

        firewall = {"active": "active", "boot": "enabled", "zone": self.zone,
                    "runtime_ssh": True, "permanent_ssh": True}
        if self.remove_service:
            firewall.update(runtime_lab_service=False, permanent_lab_service=False)
        check("FW-01", firewall, firewall_state)
        check("PERM-01", {"uid": 0, "gid": 0, "mode": 0o644},
              lambda: metadata(regular(DROP_IN)) if regular(DROP_IN, optional=True) else None)
        check("PERM-02", self.desired_permissions(), self.permissions)
        return controls

    def firewall_details(self):
        try:
            return {
                scope: {
                    query: self.firewall(query, permanent=permanent)[0].split()
                    for query in ("--list-services", "--list-ports", "--list-rich-rules", "--list-forward-ports")
                }
                for scope, permanent in (("runtime", False), ("permanent", True))
            }
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
            return {"error": str(error)}

    def preflight(self):
        if len(self.connection) != 4:
            raise ValueError("SSH_CONNECTION is required to evaluate effective SSH policy")
        command(SSHD, "-t")
        command("systemctl", "is-active", "sshd")
        command("systemctl", "is-active", "firewalld")
        zone, _ = command("firewall-cmd", f"--get-zone-of-interface={self.interface}")
        if zone != self.zone:
            raise ValueError(f"Interface {self.interface} is in {zone}, expected {self.zone}")
        if self.connection[3] != "22" or (
            command("firewall-cmd", "--info-service=ssh")[0].split("ports:", 1)[-1].splitlines()[0].strip() != "22/tcp"
        ):
            raise ValueError("This lab requires the standard firewalld SSH service on TCP 22")
        if command("getenforce")[0] not in ("Enforcing", "Permissive"):
            raise ValueError("SELinux must already be enabled")
        if self.persistent_selinux() not in ("enforcing", "permissive"):
            raise ValueError("Expected one enforcing or permissive SELINUX setting")
        if set(Path("/proc/cmdline").read_text().split()) & {"enforcing=0", "selinux=0"}:
            raise ValueError("Remove the conflicting SELinux boot setting first")
        if self.enabled() not in ("enabled", "disabled"):
            raise ValueError("Unsupported firewalld boot state")
        self.permissions()
        regular(DROP_IN, optional=True)
        regular(SELINUX)

    def snapshot(self):
        services = ["ssh"] + ([self.remove_service] if self.remove_service else [])
        return {
            "sshd": read_file(DROP_IN, optional=True),
            "selinux": read_file(SELINUX),
            "enforcement": command("getenforce")[0],
            "firewalld_boot": self.enabled(),
            "firewall": {scope: {service: self.allowance(service, permanent) for service in services}
                         for scope, permanent in (("runtime", False), ("permanent", True))},
            "permissions": self.permissions(),
        }

    def set_allowance(self, service, enabled, permanent):
        if self.allowance(service, permanent) != enabled:
            operation = "add" if enabled else "remove"
            self.firewall(f"--{operation}-service={service}", permanent=permanent)

    def apply(self, before):
        permissions = self.desired_permissions()
        set_metadata(self.ssh_dir, permissions["directory"])
        set_metadata(self.keys, permissions["keys"])

        if before["firewalld_boot"] != "enabled":
            command("systemctl", "enable", "firewalld")
        for permanent in (False, True):
            self.set_allowance("ssh", True, permanent)
            if self.remove_service:
                self.set_allowance(self.remove_service, False, permanent)

        old = before["sshd"]
        ssh_changed = old is None or base64.b64decode(old["data"]) != SSH_CONFIG or (
            old["uid"], old["gid"], old["mode"]
        ) != (0, 0, 0o644)
        if ssh_changed:
            write_file(DROP_IN, SSH_CONFIG, 0, 0, 0o644)
            command("restorecon", str(DROP_IN))
        command(SSHD, "-t")
        failed = [item["id"] for item in self.audit()
                  if item["id"].startswith("SSH-") and item["status"] != "pass"]
        if failed:
            raise ValueError(f"SSH include order or Match rules prevent policy: {', '.join(failed)}")
        if ssh_changed:
            command("systemctl", "reload", "sshd")

        if self.persistent_selinux() != "enforcing":
            saved = before["selinux"]
            config = re.sub(rb"^SELINUX[ \t]*=[ \t]*[^\s]+", b"SELINUX=enforcing",
                            base64.b64decode(saved["data"]), flags=re.M)
            write_file(SELINUX, config, saved["uid"], saved["gid"], saved["mode"], saved["context"])
        if before["enforcement"] != "Enforcing":
            command("setenforce", "1")

    def restore(self, before):
        if before["enforcement"] == "Permissive" and command("getenforce")[0] != "Permissive":
            command("setenforce", "0")
        for scope, services in before["firewall"].items():
            for service, enabled in services.items():
                if enabled:
                    self.set_allowance(service, True, scope == "permanent")

        ssh_changed = read_file(DROP_IN, optional=True) != before["sshd"]
        restore_file(DROP_IN, before["sshd"])
        command(SSHD, "-t")
        if ssh_changed:
            command("systemctl", "reload", "sshd")
        restore_file(SELINUX, before["selinux"])
        if before["enforcement"] == "Enforcing" and command("getenforce")[0] != "Enforcing":
            command("setenforce", "1")
        set_metadata(self.ssh_dir, before["permissions"]["directory"])
        set_metadata(self.keys, before["permissions"]["keys"])
        for scope, services in before["firewall"].items():
            for service, enabled in services.items():
                if not enabled:
                    self.set_allowance(service, False, scope == "permanent")
        if self.enabled() != before["firewalld_boot"]:
            verb = "enable" if before["firewalld_boot"] == "enabled" else "disable"
            command("systemctl", verb, "firewalld")

    def run_apply(self, report):
        self.preflight()
        before = self.snapshot()
        run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:12]
        path = STATE / (run_id + ".json")
        manifest = {"baseline": BASELINE, "identity": self.identity, "before": before, "state": "pending"}
        save_manifest(path, manifest)
        report["run_id"] = run_id
        try:
            self.apply(before)
            report["controls"] = self.audit()
            if any(item["status"] != "pass" for item in report["controls"]):
                raise ValueError("Baseline verification failed")
            after = self.snapshot()
            report["changed"] = before != after
            manifest.update(after=after, state="applied" if report["changed"] else "no-change")
            save_manifest(path, manifest)
        except Exception:
            self.restore(before)
            if self.snapshot() != before:
                raise RuntimeError("Recovery did not reproduce the captured state")
            manifest["state"] = "restored"
            save_manifest(path, manifest)
            report["recovery"] = "restored"
            raise

    def run_rollback(self, report, run_id):
        if not re.fullmatch(r"\d{8}T\d{6}Z-[0-9a-f]{12}", run_id):
            raise ValueError("Provide a valid change ID")
        path = STATE / (run_id + ".json")
        regular(path)
        manifest = json.loads(path.read_text())
        if manifest["identity"] != self.identity or manifest["baseline"] != BASELINE:
            raise ValueError("Manifest target or baseline does not match")
        report["run_id"] = run_id
        current = self.snapshot()
        if current == manifest["before"]:
            manifest["state"] = "restored"
            save_manifest(path, manifest)
            report["restored"] = True
            return
        if manifest["state"] != "applied" or current != manifest["after"]:
            raise ValueError("Managed state differs from the applied snapshot. Inspect from the console.")
        self.restore(manifest["before"])
        if self.snapshot() != manifest["before"]:
            raise RuntimeError("Rollback did not reproduce the captured state")
        manifest["state"] = "restored"
        save_manifest(path, manifest)
        report.update(changed=True, restored=True)


def lynis_audit():
    executable = shutil.which("lynis")
    if not executable:
        return {"status": "skipped", "reason": "Lynis unavailable"}
    with tempfile.TemporaryDirectory(prefix="linuxshield-lynis-") as directory:
        report = Path(directory) / "report.dat"
        log = Path(directory) / "lynis.log"
        result = subprocess.run(
            [executable, "audit", "system", "--quick", "--no-colors",
             "--report-file", str(report), "--log-file", str(log)],
            capture_output=True, text=True, timeout=600,
        )
        if result.returncode or not report.is_file():
            return {"status": "error", "exit_code": result.returncode}
        version, _ = command(executable, "show", "version")
        prefixes = ("hardening_index=", "warning[]=", "suggestion[]=")
        return {"status": "complete", "version": version,
                "findings": [line for line in report.read_text().splitlines() if line.startswith(prefixes)]}


def main():
    action, user, zone, interface, remove_service, run_id, lynis, connection = sys.argv[1:]
    report = {
        "baseline": BASELINE, "action": action, "changed": False,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    try:
        report["os_release"] = Path("/etc/redhat-release").read_text().strip()
        baseline = Baseline(user, zone, interface, remove_service, connection)
        if action in ("apply", "rollback"):
            with transaction():
                if action == "apply":
                    baseline.run_apply(report)
                else:
                    baseline.run_rollback(report, run_id)
        if action == "plan":
            baseline.preflight()
        if "controls" not in report:
            report["controls"] = baseline.audit()
        if action == "plan":
            report["work"] = [item["id"] for item in report["controls"] if item["status"] != "pass"]
            if not DROP_IN.exists() or DROP_IN.read_bytes() != SSH_CONFIG:
                report["work"].append("Update managed SSH drop-in")
        report["passed"] = all(item["status"] == "pass" for item in report["controls"])
        report["firewall_observations"] = baseline.firewall_details()
        if action == "audit" and lynis == "yes":
            try:
                report["lynis"] = lynis_audit()
            except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
                report["lynis"] = {"status": "error", "reason": str(error)}
        print(json.dumps(report))
        return 0
    except Exception as error:
        report["error"] = str(error)
        print(json.dumps(report))
        return 1


if __name__ == "__main__":
    sys.exit(main())
