"""Dynamic py_modules enumeration for the Pansym98 port tree.

The translated program lives in the ``pansym`` package
(docs/refactor/ARCHITECTURE.md); the only flat top-level module left is
``entry.py``, the documented compatibility forwarder.  The flat modules
are enumerated here as py_modules and the package is picked up by
find_packages.  Only runtime modules are included (setup.py itself is
excluded automatically by setuptools' default sdist/wheel pruning of
the build files).
"""

import os

from setuptools import find_packages, setup

HERE = os.path.dirname(os.path.abspath(__file__))

py_modules = sorted(
    fname[:-3]
    for fname in os.listdir(HERE)
    if fname.endswith(".py") and fname != "setup.py"
)

setup(
    py_modules=py_modules,
    packages=find_packages(include=["pansym", "pansym.*"]),
)
