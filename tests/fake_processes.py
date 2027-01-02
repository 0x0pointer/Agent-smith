"""In-memory stand-in for ``control_plane.processes.OsProcesses``: a process is a record."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class Proc:
    args: list
    env: dict
    state: str = "running"          # running | dead
    code: int | None = None
    refuses_to_stop: bool = False


class FakeProcesses:
    def __init__(self):
        self.procs: dict[int, Proc] = {}
        self.docker_calls: list[tuple] = []
        self.docker_result: tuple[int, str] = (0, "")
        self.spawn_error: OSError | None = None
        self.dies_with: tuple[int, str] | None = None       # (exit code, log line) of the next process

    def spawn(self, args, *, cwd, env=None, log=None, detached=False, own_group=False) -> int:
        if self.spawn_error:
            raise self.spawn_error
        pid = 1000 + len(self.procs)
        proc = self.procs[pid] = Proc([str(a) for a in args], dict(env or {}))
        if log is not None:
            log.parent.mkdir(parents=True, exist_ok=True)
        if self.dies_with:
            proc.state, proc.code = "dead", self.dies_with[0]
            log.write_text(self.dies_with[1] + "\n", encoding="utf-8")
        return pid

    def die(self, pid: int, code: int = 0) -> None:
        self.procs[pid].state, self.procs[pid].code = "dead", code

    def exit_code(self, pid, wait_s=0):
        return self.procs[pid].code if pid in self.procs else None

    def alive(self, pid) -> bool:
        return pid in self.procs and self.procs[pid].state == "running"

    def terminate(self, pid) -> bool:
        if not self.alive(pid):
            return False
        self.die(pid, -15)
        return True

    def stop_tree(self, pid) -> list[str]:
        if self.alive(pid) and self.procs[pid].refuses_to_stop:
            return ["access denied"]
        self.terminate(pid)
        return []

    def docker(self, *args) -> tuple[int, str]:
        self.docker_calls.append(args)
        return self.docker_result
