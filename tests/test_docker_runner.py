import pytest



def test_run_converts_timeout_to_runtime_error(tmp_path):
    """A command exceeding its timeout must surface as RuntimeError
    (the fleet answers 502 with the step context), never an unhandled
    subprocess.TimeoutExpired 500."""
    import subprocess

    from fleet.docker_runner import DockerRunner

    with pytest.raises(RuntimeError, match="timed out after 0.2"):
        DockerRunner().run(["sleep", "2"], timeout=0.2)
