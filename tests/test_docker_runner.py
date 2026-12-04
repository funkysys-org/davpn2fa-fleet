import pytest



def test_run_converts_timeout_to_runtime_error(tmp_path):
    """A command exceeding its timeout must surface as RuntimeError
    (the fleet answers 502 with the step context), never an unhandled
    subprocess.TimeoutExpired 500."""
    import subprocess

    from fleet.docker_runner import DockerRunner

    with pytest.raises(RuntimeError, match="timed out after 0.2"):
        DockerRunner().run(["sleep", "2"], timeout=0.2)


def test_stream_converts_timeout_to_runtime_error():
    """The streaming path (init-pki in background provisioning) enforces
    the budget the same way run() does: kill + RuntimeError."""
    from fleet.docker_runner import DockerRunner

    seen = []
    argv = ["sh", "-c", "echo line-one; sleep 5; echo line-two"]
    with pytest.raises(RuntimeError, match="timed out after 0.2"):
        DockerRunner().stream(argv, seen.append, timeout=0.2)
    assert seen == ["line-one"]  # early lines streamed, the late one never came
