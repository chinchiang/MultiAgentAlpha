"""Linux isolation for model evaluation (docs/model-eval-runbook.md). Build a Bubblewrap command from explicit
mounts. Reads interpreter paths and output metadata. A missing prerequisite is fatal. No ambient network.
"""

from __future__ import annotations

import sys
from pathlib import Path


def isolated(argv: list[str], env: dict[str, str], *, output: Path | None, datasets: str, proxy: Path | None,
             memory_mib: int, cpu_seconds: int, processes: int) -> list[str]:
    """Mount the interpreter, its venv and input files read-only. Only the run directory persists writes."""
    if sys.platform != "linux" or sys.prefix == sys.base_prefix:
        raise ValueError("isolated evaluation needs Linux and a dedicated virtual environment")
    if min(memory_mib, cpu_seconds, processes) <= 0:
        raise ValueError("evaluation limits must be positive")
    command = ["/usr/bin/setpriv", "--no-new-privs", "--", "/usr/bin/bwrap", "--unshare-all", "--unshare-user",
               "--die-with-parent", "--cap-drop", "ALL", "--disable-userns",
               "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--dir", "/tmp/home", "--chdir", "/tmp/home"]
    for name in ("PATH", "PYTHONPATH", "VIRTUAL_ENV", "XDG_CACHE_HOME", "HF_HOME", "AWS_CONFIG_FILE",
                 "AWS_SHARED_CREDENTIALS_FILE", "AWS_WEB_IDENTITY_TOKEN_FILE"):
        env.pop(name, None)
    env.update(HOME="/tmp/home", USERPROFILE="/tmp/home", PATH=f"{sys.prefix}/bin:/usr/bin", TMP="/tmp", TEMP="/tmp",
               TMPDIR="/tmp", PYTHONNOUSERSITE="1", PYTHONSAFEPATH="1", AWS_EC2_METADATA_DISABLED="true")
    mounts = ["/usr", "/lib", "/lib64", "/bin", "/etc/ssl/certs", "/etc/ld.so.cache", sys.base_prefix, sys.prefix]
    executable = Path(sys.executable)
    # A venv can chain python -> python3.11 -> a managed interpreter under a version alias.
    seen: set[Path] = set()
    while executable.is_symlink():
        if executable in seen:
            raise ValueError("interpreter symlink cycle")
        seen.add(executable)
        executable = executable.parent / executable.readlink()
        prefix = executable.parent.parent
        if prefix.resolve() == Path(sys.base_prefix).resolve():
            mounts.append(str(prefix))
    if datasets:
        mounts.append(str(Path(datasets).absolute()))
    if env.get("SSL_CERT_FILE"):
        mounts.append(env["SSL_CERT_FILE"])
    for path in dict.fromkeys(mounts):
        if not Path(path).is_absolute() or Path(path).resolve() == Path("/"):
            raise ValueError("invalid sandbox mount")
        command.extend(["--ro-bind", path, path])
    if output is not None:
        if output.absolute() != output.resolve() or output.resolve() in (Path("/"), Path.home(), Path.cwd()):
            raise ValueError("use a dedicated output directory without symlinks")
        command.extend(["--bind", str(output.absolute()), str(output.absolute())])
    if proxy:
        if not proxy.is_socket():
            raise ValueError("the approved proxy must be a Unix socket")
        relay = str(Path(__file__).with_name("eval_proxy.py").resolve())
        command.extend(["--ro-bind", str(proxy.resolve()), "/proxy.sock", "--ro-bind", relay, "/relay.py"])
        argv = [sys.executable, "-I", "-S", "/relay.py", *argv]
    limits = ["/usr/bin/prlimit", f"--as={memory_mib * 1024 * 1024}",
               f"--cpu={cpu_seconds}", f"--nproc={processes}", "--core=0", "--nofile=1024", "--"]
    return [*command, "--", *limits, *argv]
