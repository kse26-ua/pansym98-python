# PyInstaller spec for the Pansym98 Python port one-file exe.
#
# Build (from the source-tree root):
#     py -3.13 -m PyInstaller pansym.spec --noconfirm
# Output: dist\pansym.exe
#
# Deep-refactor step 49 (docs/refactor/ARCHITECTURE.md): the entry point
# is the `pansym` package (pansym/__main__.py -> pansym/cli.py, the same
# code as `python -m pansym`); the retired flat pansym.py launcher is
# gone.
#
# Two port-specific bundling requirements:
# 1. kernel32 install() sweeps the pansym package sources and
#    import-patches their KERNEL32 stubs (since step 50 the sweep walks
#    the package directory; the flat shims are gone).  The sweep needs
#    real source files on disk, so the package tree is bundled as data
#    files (in the frozen bundle the sweep root resolves under
#    _MEIPASS).
# 2. pe_image/arena serves .rdata/.data bytes to the arena at runtime;
#    the Pansym98.exe image is bundled as a data file so the one-file
#    exe is standalone (resolved via sys._MEIPASS inside the bundle).

import os

from PyInstaller.utils.hooks import collect_submodules

SPECDIR = os.path.abspath(os.getcwd())

SOURCES = sorted(
    f for f in os.listdir(SPECDIR)
    if f.endswith(".py") and f not in ("setup.py", "pansym.py")
)

datas = [(os.path.join(SPECDIR, f), ".") for f in SOURCES]

# Package sources as data files (the kernel32 stub sweep enumerates
# the package directory at runtime).
PKGDIR = os.path.join(SPECDIR, "pansym")
for dirpath, dirnames, filenames in os.walk(PKGDIR):
    dirnames[:] = [d for d in dirnames if d != "__pycache__"]
    for fn in sorted(filenames):
        if fn.endswith(".py"):
            src = os.path.join(dirpath, fn)
            dst = os.path.relpath(dirpath, SPECDIR)
            datas.append((src, dst))

_IMAGE = os.path.join(SPECDIR, "Pansym98.exe")
if os.path.isfile(_IMAGE):
    datas.append((_IMAGE, "."))

hiddenimports = [f[:-3] for f in SOURCES] + collect_submodules("pansym")


a = Analysis(
    [os.path.join(SPECDIR, "pansym", "__main__.py")],
    pathex=[SPECDIR],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="pansym",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    onefile=True,
)
