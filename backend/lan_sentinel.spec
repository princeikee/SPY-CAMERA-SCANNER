# PyInstaller spec for the LAN Sentinel Scanner (local agent) Windows exe.
#
# Build from the backend/ directory:
#
#     pip install -r requirements-build.txt
#     pyinstaller lan_sentinel.spec --noconfirm
#
# Output: dist/LANSentinelScanner.exe - a single file with Python bundled, so
# users need nothing installed. CI builds and publishes it on every backend
# change; see .github/workflows/build-agent.yml.
from PyInstaller.utils.hooks import collect_submodules

# uvicorn picks its event loop, HTTP protocol and lifespan implementations by
# import string at runtime, which static analysis cannot see.
hiddenimports = collect_submodules("uvicorn") + collect_submodules("scanner")

a = Analysis(
    ["agent.py"],
    pathex=["."],
    binaries=[],
    datas=[],
    hiddenimports=hiddenimports,
    hookspath=[],
    runtime_hooks=[],
    # The agent never touches these; leaving them out keeps the exe smaller.
    excludes=["tkinter", "pytest", "IPython", "matplotlib", "numpy", "PIL"],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="LANSentinelScanner",
    debug=False,
    strip=False,
    # UPX-packed executables trip antivirus heuristics far more often.
    upx=False,
    runtime_tmpdir=None,
    # Console app on purpose: the window shows the pairing code, and closing it
    # is how the user stops the scanner.
    console=True,
)
