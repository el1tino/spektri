"""Build the standalone Spektri download for this computer, test it, and archive it.

    python packaging/build.py [--out DIR] [--label LABEL] [--skip-test]

1. PyInstaller builds a one-folder program: the target computer needs no Python.
2. The end-to-end test does what a consultant and a client do. It builds an assessment
   pack that includes the new program, unzips it, and runs the pack's double-click
   launcher against a TLS server on this computer's loopback address. The run must
   scan, write the report, and write the results zip with the address hidden.
3. The program goes into spektri-VERSION[-LABEL]-PLATFORM.zip, with a .sha256 file.

Works the same on Windows, macOS and Linux; the release workflow runs it on each.
Install the build tools first: python -m pip install . -r packaging/requirements.txt
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import hashlib
import os
import platform
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import zipfile
from collections.abc import Iterator
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WINDOWS = os.name == "nt"
EXE = "spektri.exe" if WINDOWS else "spektri"


def platform_tag() -> str:
    system = {"win32": "windows", "darwin": "macos"}.get(sys.platform, sys.platform)
    if system.startswith("linux"):
        system = "linux"
    machine = platform.machine().lower()
    arch = {"amd64": "x64", "x86_64": "x64", "aarch64": "arm64"}.get(machine, machine)
    return f"{system}-{arch}"


def spektri_version() -> str:
    from spektri import __version__  # noqa: PLC0415

    return __version__


# --------------------------------------------------------------------------- build
def version_file(work: Path, version: str) -> Path:
    """Windows file properties (Details tab). Unlabelled programs look more suspicious
    to antivirus heuristics."""
    numbers = [int("".join(c for c in part if c.isdigit()) or 0) for part in version.split(".")]
    vers = tuple([*numbers, 0, 0, 0, 0][:4])
    path = work / "version-info.txt"
    path.write_text(
        f"""VSVersionInfo(
  ffi=FixedFileInfo(filevers={vers}, prodvers={vers}, mask=0x3f, flags=0x0, OS=0x40004,
    fileType=0x1, subtype=0x0, date=(0, 0)),
  kids=[
    StringFileInfo([StringTable('040904B0', [
      StringStruct('CompanyName', 'Daniel Tiihonen'),
      StringStruct('FileDescription', 'Spektri post-quantum readiness scanner'),
      StringStruct('FileVersion', '{version}'),
      StringStruct('InternalName', 'spektri'),
      StringStruct('LegalCopyright', 'Daniel Tiihonen. Apache License 2.0'),
      StringStruct('OriginalFilename', 'spektri.exe'),
      StringStruct('ProductName', 'Spektri'),
      StringStruct('ProductVersion', '{version}')])]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
""",
        encoding="utf-8",
    )
    return path


def build(work: Path, version: str) -> Path:
    work.mkdir(parents=True, exist_ok=True)
    args = [
        sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--onedir",
        "--console", "--noupx", "--name", "spektri",
        "--collect-data", "spektri", "--copy-metadata", "spektri",
        "--exclude-module", "tkinter",
        "--distpath", str(work / "dist"), "--workpath", str(work / "build"),
        "--specpath", str(work),
    ]  # fmt: skip
    if WINDOWS:
        args += ["--version-file", str(version_file(work, version))]
    entry = str(ROOT / "packaging" / "spektri_main.py")
    subprocess.run([*args, entry], check=True)  # noqa: S603 - our own build command
    program = work / "dist" / "spektri"
    if not (program / EXE).is_file():
        raise SystemExit(f"PyInstaller did not produce {program / EXE}")
    return program


# --------------------------------------------------------------------------- test
@contextlib.contextmanager
def tls_server(directory: Path) -> Iterator[int]:
    """A TLS server on 127.0.0.1 with a throwaway self-signed P-256 certificate."""
    from cryptography import x509  # noqa: PLC0415
    from cryptography.hazmat.primitives import hashes, serialization  # noqa: PLC0415
    from cryptography.hazmat.primitives.asymmetric import ec  # noqa: PLC0415
    from cryptography.x509.oid import NameOID  # noqa: PLC0415

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    cert_pem, key_pem = directory / "cert.pem", directory / "key.pem"
    cert_pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_pem.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert_pem, key_pem)
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(16)
    sock.settimeout(0.2)
    stop = threading.Event()

    def serve(conn: socket.socket) -> None:
        conn.settimeout(5)
        with contextlib.suppress(OSError), ctx.wrap_socket(conn, server_side=True) as tls:
            tls.recv(1)
        conn.close()

    def accept() -> None:
        while not stop.is_set():
            try:
                conn, _ = sock.accept()
            except OSError:
                continue
            threading.Thread(target=serve, args=(conn,), daemon=True).start()

    thread = threading.Thread(target=accept, daemon=True)
    thread.start()
    try:
        yield sock.getsockname()[1]
    finally:
        stop.set()
        thread.join(timeout=2)
        sock.close()


def run(cmd: list[str], cwd: Path, env: dict[str, str], stdin: str = "") -> str:
    print("$", " ".join(cmd), flush=True)
    proc = subprocess.run(  # noqa: S603 - the program under test
        cmd, cwd=cwd, env=env, input=stdin, capture_output=True, text=True, timeout=600, check=False
    )
    print(proc.stdout, proc.stderr, sep="", flush=True)
    if proc.returncode != 0:
        raise SystemExit(f"{cmd[0]} exited with {proc.returncode}")
    return proc.stdout


def extract(archive: Path, target: Path) -> None:
    """Unzip and keep the Unix permission bits, as unzip and macOS Archive Utility do."""
    with zipfile.ZipFile(archive) as zf:
        for info in zf.infolist():
            path = Path(zf.extract(info, target))
            mode = (info.external_attr >> 16) & 0o777
            if mode and not WINDOWS:
                path.chmod(mode)


def end_to_end(program: Path, work: Path, version: str) -> None:
    exe = str(program / EXE)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("SPEKTRI_", "PYTHON"))}
    env["SPEKTRI_NO_BROWSER"] = "1"
    consultant = dict(env, SPEKTRI_HOME=str(work / "consultant-home"))

    out = run([exe, "version"], work, consultant)
    if f"spektri {version}" not in out or "policy" not in out:
        raise SystemExit("the program reports the wrong version")
    run([exe, "policy", "verify"], work, consultant)
    with tls_server(work) as port:
        run(
            [exe, "init", "--dir", "acme", "-y", "--no-scan", "--approver", "Release test",
             "--ticket", "BUILD", "--target", f"127.0.0.1:{port}"],
            work, consultant,
        )  # fmt: skip
        run(
            [exe, "pack", "--dir", "acme", "--client", "Release test", "--consultant",
             "Spektri build", "--program", str(program), "-o", "pack.zip"],
            work, consultant,
        )  # fmt: skip
        extract(work / "pack.zip", work / "client")
        folder = work / "client" / "Release-test-spektri"
        launcher = ["cmd", "/c", "Run Spektri.cmd"] if WINDOWS else ["sh", "Run Spektri.command"]
        # "y" answers "Check 1 service now?"; the empty line is "Press Enter to close".
        run(launcher, folder, env, stdin="y\n\n")
    reports = list((folder / "reports").glob("spektri-report-*.html"))
    results = list(folder.glob("spektri-results-*.zip"))
    if not reports or not results or not (folder / "data" / "spektri.db").is_file():
        raise SystemExit("the pack run did not write its report, results zip and data")
    with zipfile.ZipFile(results[0]) as zf:
        if b"127.0.0.1" in zf.read("report.json"):
            raise SystemExit("the results zip shows the scanned address")
    print("end-to-end test passed", flush=True)


# --------------------------------------------------------------------------- archive
README = """\
Spektri {version} for {platform}

{start}

Keep the _internal folder next to the program. Spektri needs no installation and no
administrator rights. It stores its data in your user profile; set SPEKTRI_HOME to keep
it somewhere else.

Check the download: its SHA-256 hash must match the .sha256 file published with it.
Source and documentation: https://github.com/el1tino/spektri
"""


def archive(program: Path, out: Path, version: str, label: str) -> Path:
    tag = platform_tag()
    name = "-".join(p for p in ("spektri", version, label, tag) if p)
    start = (
        "Double-click spektri.exe for the guided check, or run it in a terminal:\n"
        "  spektri.exe --help"
        if WINDOWS
        else "Run it in a terminal:\n  ./spektri          (guided check)\n  ./spektri --help"
    )
    readme = README.format(version=version, platform=tag, start=start)
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"{name}.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for file in sorted(program.rglob("*")):
            if file.is_file():
                info = zipfile.ZipInfo.from_file(file, f"{name}/{file.relative_to(program)}")
                info.create_system = 3
                executable = file.name == EXE or file.stat().st_mode & stat.S_IXUSR
                info.external_attr = (stat.S_IFREG | (0o755 if executable else 0o644)) << 16
                info.compress_type = zipfile.ZIP_DEFLATED
                zf.writestr(info, file.read_bytes())
        for extra, text in (("README.txt", readme), ("LICENSE", None)):
            data = text.encode() if text else (ROOT / extra).read_bytes()
            info = zipfile.ZipInfo(f"{name}/{extra}", dt.datetime.now().timetuple()[:6])
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, data)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    (out / f"{name}.zip.sha256").write_text(f"{digest}  {path.name}\n", encoding="ascii")
    print(f"{path}\nsha256 {digest}", flush=True)
    return path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--out", type=Path, default=ROOT / "release")
    parser.add_argument("--label", default="", help="added to the file name, e.g. preview")
    parser.add_argument("--skip-test", action="store_true", help="build and archive only")
    args = parser.parse_args()
    version = spektri_version()
    with tempfile.TemporaryDirectory(prefix="spektri-build-") as tmp:
        work = Path(tmp)
        program = build(work / "pyinstaller", version)
        if not args.skip_test:
            test_dir = work / "test"
            test_dir.mkdir()
            end_to_end(program, test_dir, version)
        archive(program, args.out.resolve(), version, args.label)
        shutil.rmtree(work / "pyinstaller", ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
