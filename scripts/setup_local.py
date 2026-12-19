"""以 CPython 3.12 在全新目錄安裝 MARA，驗證相依套件及模擬設定。"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCKS = ("pip", "compat", "build")


def install(target: Path, wheels: Path, offline: bool) -> Path:
    if sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 12):
        raise ValueError("快速安裝需要 CPython 3.12，其他版本請見 INSTALL.md")
    if target.exists() or target.is_symlink():
        raise ValueError("環境目錄已存在，請換用新目錄，舊環境可保留供回復")
    if wheels.is_relative_to(target) or target.is_relative_to(wheels):
        raise ValueError("環境與套件目錄必須分開")
    if offline and not wheels.is_dir():
        raise ValueError("找不到離線套件目錄，請先在相同平台準備套件")
    if not offline:
        wheels.mkdir(parents=True, exist_ok=True)
    target.mkdir(parents=True, mode=0o700)
    venv.EnvBuilder(with_pip=True).create(target)
    python = target / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PIP_", "MARA_", "PYTHON"))}
    env.update(PIP_CONFIG_FILE=os.devnull, MARA_HOME=str(ROOT))

    def run(*argv: str) -> None:
        subprocess.run([str(python), "-I", "-X", "utf8", "-m", *argv], cwd=ROOT, env=env, check=True)

    pip = ("pip", "--disable-pip-version-check", "--no-input", "--no-cache-dir")
    for lock in LOCKS:
        args = ("--only-binary=:all:", "--require-hashes", "-r", str(ROOT / f"tools/{lock}-requirements.txt"))
        if not offline:
            run(*pip, "download", "--dest", str(wheels), *args)
        run(*pip, "install", "--no-index", "--find-links", str(wheels), *args)
    with tempfile.TemporaryDirectory() as tmp:
        run(*pip, "wheel", "--no-deps", "--no-build-isolation", "--no-index", "-w", tmp, str(ROOT))
        wheel, = Path(tmp).glob("mara-*.whl")
        run(*pip, "install", "--no-deps", "--no-index", str(wheel))
    run(*pip, "check")
    run("mara", "--version")
    run("mara", "check-config", "config/mara.mock.yaml")
    return python


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env", type=Path, required=True, help="新的虛擬環境路徑")
    parser.add_argument("--wheels", type=Path, required=True, help="相同作業系統及架構的套件目錄")
    parser.add_argument("--offline", action="store_true", help="僅使用本機套件，禁止查詢套件索引")
    args = parser.parse_args()
    try:
        if args.env.is_symlink():
            raise ValueError("環境路徑不可使用符號連結")
        python = install(args.env.resolve(), args.wheels.resolve(), args.offline)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"安裝失敗。請核對版本、寫入權限與套件雜湊，排除問題後另選新目錄重試。{error}", file=sys.stderr)
        return 1
    print(f'安裝及模擬設定檢查完成。查看操作說明請執行 "{python}" -m mara --help')
    return 0


if __name__ == "__main__":
    sys.exit(main())
