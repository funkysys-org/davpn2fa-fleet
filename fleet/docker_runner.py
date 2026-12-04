from collections import deque
"""Docker runner — the seam between the fleet API and the host daemon.

Every container operation goes through Runner.run(argv). Unit tests
inject a fake; production uses the real subprocess. No shell strings
ever — argv lists only (injection-proof by construction).
"""

import subprocess
import threading


class DockerRunner:
    """Runs the real docker CLI. The fleet API runs on the host (systemd)
    or in a socket-mounted container; either way the daemon is local."""

    DEFAULT_TIMEOUT = 600          # docker ops
    LONG_TIMEOUT = 1800            # init-pki: RSA-4096 CA + gen-dh

    def compose(self, project: str, *args: str, timeout: int = None):
        return self.run(
            ["docker", "compose", "-p", project, *args], timeout=timeout
        )

    def exec(self, project: str, service: str, *args: str, timeout: int = None):
        # -T: no TTY — an API is not a terminal
        return self.compose(project, "exec", "-T", service, *args, timeout=timeout)

    def stream(self, argv, sink, timeout: int = None):
        """Run argv, feed every stdout line (stderr merged) to sink.
        Same timeout semantics as run(): an overrun kills the process
        and raises RuntimeError with the elapsed budget."""
        budget = timeout or self.DEFAULT_TIMEOUT
        proc = subprocess.Popen(
            argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, bufsize=1,
        )
        state = {"overrun": False}

        def _kill():
            state["overrun"] = True
            proc.kill()

        watchdog = threading.Timer(budget, _kill)
        watchdog.start()
        try:
            for line in proc.stdout:
                text = line.rstrip("\n")
                sink(text)
        finally:
            watchdog.cancel()
            proc.wait()
        if state["overrun"]:
            raise RuntimeError(
                f"command timed out after {budget}s: "
                f"{' '.join(argv[:8])}"
            )
        out = subprocess.CompletedProcess(argv, proc.returncode)
        return out

    def run(self, argv, timeout: int = None):
        try:
            return subprocess.run(
                argv, capture_output=True, text=True,
                timeout=timeout or self.DEFAULT_TIMEOUT, check=False
            )
        except subprocess.TimeoutExpired as exc:
            # convert at the seam: the fleet answers 502 with the honest
            # step context, never an unhandled 500
            raise RuntimeError(
                f"command timed out after {exc.timeout}s: "
                f"{' '.join(argv[:8])}"
            ) from None


class FakeRunner:
    """Records every call; returns canned responses queued per command
    prefix. Unit tests assert on calls and feed outputs."""

    LONG_TIMEOUT = 1800  # mirrors DockerRunner (referenced by callers)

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

    def compose(self, project, *args, timeout=None):
        return self.run(["docker", "compose", "-p", project, *args])

    def exec(self, project, service, *args, timeout=None):
        return self.compose(project, "exec", "-T", service, *args)

    def stream(self, argv, sink, timeout=None):
        self.calls.append(list(argv))
        proc = self._respond(argv)
        out = (proc.stdout or "") + (proc.stderr or "")
        for line in out.splitlines():
            sink(line)
        return proc

    def run(self, argv, timeout=None):
        self.calls.append(list(argv))
        return self._respond(argv)
