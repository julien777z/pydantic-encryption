import os
from pathlib import Path
from subprocess import PIPE, run


def run_command(*command: str) -> str:
    """Run a command, leaving its errors in the job log, and return its output."""

    return run(command, check=True, stdout=PIPE, text=True).stdout.strip()


if __name__ == "__main__":
    version = run_command("poetry", "version", "--short")

    run_command("git", "config", "user.name", "github-actions")
    run_command("git", "config", "user.email", "github-actions@github.com")
    run_command("git", "commit", "pyproject.toml", "-m", f"chore(release): bump version to {version}")
    run_command("git", "tag", version)
    run_command("git", "push", "--atomic", "origin", "HEAD", f"refs/tags/{version}")

    with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
        output.write(f"version={version}\n")
