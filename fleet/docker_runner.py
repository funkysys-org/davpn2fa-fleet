"""Docker runner — the seam between the fleet API and the host daemon.

Every container operation goes through Runner.run(argv). Unit tests
inject a fake; production uses the real subprocess. No shell strings
ever — argv lists only (injection-proof by construction).
"""

import subprocess


class DockerRunner:
    """Runs the real docker CLI. The fleet API runs on the host (systemd)
    or in a socket-mounted container; either way the daemon is local."""

    def compose(self, project: str, *args: str) -> subprocess.CompletedProcess:
        return self.run(
            ["docker", "compose", "-p", project, *args]
        )

    def exec(self, project: str, service: str, *args: str) -> subprocess.CompletedProcess:
        # -T: no TTY — an API is not a terminal
        return self.compose(project, "exec", "-T", service, *args)

    def run(self, argv):
        return subprocess.run(
            argv, capture_output=True, text=True, timeout=600, check=False
        )


class FakeRunner:
    """Records every call; returns canned responses queued per command
    prefix. Unit tests assert on calls and feed outputs."""

    def __init__(self):
        self.calls = []
        self.responses = []  # list of (predicate(argv)->bool, CompletedProcess)

    def queue(self, predicate, argv=None, returncode=0, stdout="", stderr=""):
        import subprocess as sp

        self.responses.append(
            (predicate, sp.CompletedProcess(argv or [], returncode, stdout, stderr))
        )

    def _respond(self, argv):
        for predicate, proc in self.responses:
            if predicate(argv):
                return proc
        return subprocess.CompletedProcess(argv, 0, "", "")

    def compose(self, project, *args):
        return self.run(["docker", "compose", "-p", project, *args])

    def exec(self, project, service, *args):
        return self.compose(project, "exec", "-T", service, *args)

    def run(self, argv):
        self.calls.append(list(argv))
        return self._respond(argv)
