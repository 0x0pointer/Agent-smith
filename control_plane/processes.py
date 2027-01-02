"""The only code in the control plane that touches operating-system processes and docker.

``OsProcesses`` is the production adapter. ``tests/fake_processes.py`` holds the in-memory one,
where a process is a record a test can mark dead, zombie or refusing.

Process checks go through psutil, not os.kill: on Windows os.kill(pid, 0) sends CTRL_C_EVENT
(signal 0) instead of probing the pid, and there is no SIGKILL. psutil maps terminate/kill onto
SIGTERM/SIGKILL on POSIX and TerminateProcess on Windows.
"""
from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import psutil

from tools.docker_cli import docker_executable

_STOP_TIMEOUT_S = 5


def _flag(name: str, value: int) -> int:
    return getattr(subprocess, name, value)


class OsProcesses:
    def __init__(self) -> None:
        # Processes this one started, by pid: lets a caller notice one that dies at once.
        self._started: dict[int, subprocess.Popen] = {}

    def spawn(self, args: list[str], *, cwd: str, env: dict | None = None, log: Path | None = None,
              detached: bool = False, own_group: bool = False) -> int:
        """Start a process that outlives the caller's terminal session; returns its pid.

        POSIX: a new session, so the terminal's SIGHUP does not reach it. On Windows
        ``own_group`` gives it its own process group and ``detached`` also takes away the
        console — otherwise closing the terminal that started it delivers CTRL_CLOSE_EVENT.
        Output is appended to ``log`` or discarded. Raises OSError when it cannot be started."""
        kwargs: dict = {"cwd": cwd, "env": env, "stdin": subprocess.DEVNULL}
        if sys.platform != "win32":
            kwargs["start_new_session"] = True
        elif own_group or detached:
            kwargs["creationflags"] = _flag("CREATE_NEW_PROCESS_GROUP", 0x00000200) | (
                _flag("DETACHED_PROCESS", 0x00000008) if detached else 0)
        if log is None:
            proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **kwargs)
        else:
            log.parent.mkdir(parents=True, exist_ok=True)
            with log.open("a", encoding="utf-8") as fh:
                proc = subprocess.Popen(args, stdout=fh, stderr=fh, **kwargs)
        pid = int(getattr(proc, "pid", 0) or 0)
        for old in [p for p in self._started if p != pid and self.exit_code(p) is not None]:
            self._started.pop(old, None)
        if pid:
            self._started[pid] = proc
        return pid

    def exit_code(self, pid: int, wait_s: float = 0) -> int | None:
        """The exit code of a process started here if it ends within ``wait_s`` seconds, else None."""
        proc = self._started.get(pid)
        if proc is None:
            return None
        try:
            code = proc.wait(timeout=wait_s) if wait_s > 0 else proc.poll()
        except subprocess.TimeoutExpired:
            return None
        except Exception:                           # not a real process handle
            return None
        return code if isinstance(code, int) and not isinstance(code, bool) else None

    def alive(self, pid: int | None) -> bool:
        """True while the process is really running.

        A child that is never waited on lingers as a zombie after it exits and still answers a
        probe. Reap it first, then treat a zombie as dead. Windows has no zombies (and no
        os.WNOHANG), so reaping is POSIX-only there."""
        if not pid or pid <= 0:
            return False
        if hasattr(os, "WNOHANG"):
            try:
                os.waitpid(pid, os.WNOHANG)
            except (ChildProcessError, OSError):
                pass                          # not our child (after a dashboard restart) or already reaped
        try:
            return psutil.Process(pid).status() != psutil.STATUS_ZOMBIE
        except Exception:
            return False

    def terminate(self, pid: int | None) -> bool:
        """Ask one process to stop. False when it is already gone."""
        if not pid or pid <= 0:
            return False
        try:
            psutil.Process(pid).terminate()
        except (psutil.Error, OSError):
            return False
        return True

    def stop_tree(self, pid: int | None) -> list[str]:
        """Stop a process and everything it started, forcing what ignores the request. Returns the
        reasons anything is still running."""
        errors: list[str] = []
        if not pid:
            return errors
        children = self._children(pid)
        if not self.terminate(pid) and not self.alive(pid):
            return errors                           # already gone; one that refuses is forced below
        for child in children:
            self.terminate(child)
        deadline = time.time() + _STOP_TIMEOUT_S
        while self.alive(pid) and time.time() < deadline:
            time.sleep(0.1)
        for target in [pid, *children]:
            if not self.alive(target):
                continue
            try:
                psutil.Process(target).kill()
            except psutil.NoSuchProcess:
                pass                                # already gone is what we wanted
            except (psutil.Error, OSError) as exc:
                errors.append(str(exc))
        self._started.pop(pid, None)
        return errors

    @staticmethod
    def _children(pid: int) -> list[int]:
        try:
            children = psutil.Process(pid).children(recursive=True)
        except (psutil.Error, OSError):
            return []
        if not isinstance(children, (list, tuple)):
            return []
        return [int(c.pid) for c in children if isinstance(getattr(c, "pid", None), int)]

    def docker(self, *args: str) -> tuple[int, str]:
        """Run one docker command; (return code, stderr). Raises OSError without docker."""
        result = subprocess.run([docker_executable(), *args], capture_output=True, text=True, check=False)
        return result.returncode, (result.stderr or "").strip()


# The adapter the control plane uses. Tests swap in the in-memory one.
adapter = OsProcesses()
