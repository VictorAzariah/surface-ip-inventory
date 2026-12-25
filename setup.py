"""Setuptools packaging script for surface-ip-inventory."""

from __future__ import annotations

import re
from pathlib import Path

from setuptools import find_packages, setup

ROOT = Path(__file__).parent


def _read_version() -> str:
    init_text = (ROOT / "surface_ip_inventory" / "__init__.py").read_text(encoding="utf-8")
    match = re.search(r'^__version__\s*=\s*"([^"]+)"', init_text, re.MULTILINE)
    if not match:
        raise RuntimeError("Could not determine package version from surface_ip_inventory/__init__.py")
    return match.group(1)


def _read_requirements() -> list[str]:
    req_file = ROOT / "requirements.txt"
    requirements: list[str] = []
    for raw_line in req_file.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if line and not line.startswith("#") and not line.startswith("-r"):
            requirements.append(line)
    return requirements


setup(
    name="surface-ip-inventory",
    version=_read_version(),
    description=(
        "Authorized OSINT CLI to collect, validate, deduplicate, and scope-filter "
        "IPv4/IPv6 assets from Shodan, FOFA, Censys, and ZoomEye official APIs."
    ),
    long_description=(ROOT / "README.md").read_text(encoding="utf-8"),
    long_description_content_type="text/markdown",
    author="VictorAzariah",
    url="https://github.com/VictorAzariah/surface-ip-inventory",
    project_urls={
        "Source": "https://github.com/VictorAzariah/surface-ip-inventory",
        "Issues": "https://github.com/VictorAzariah/surface-ip-inventory/issues",
        "Releases": "https://github.com/VictorAzariah/surface-ip-inventory/releases",
    },
    license="MIT",
    python_requires=">=3.11",
    packages=find_packages(include=["surface_ip_inventory", "surface_ip_inventory.*"]),
    include_package_data=True,
    install_requires=_read_requirements(),
    extras_require={
        "dev": ["pytest>=8.0.0,<10.0.0"],
    },
    entry_points={
        "console_scripts": [
            "surface-ip-inventory=surface_ip_inventory.cli:main",
        ],
    },
    classifiers=[
        "Development Status :: 4 - Beta",
        "Environment :: Console",
        "Intended Audience :: Information Technology",
        "Intended Audience :: System Administrators",
        "Operating System :: OS Independent",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Programming Language :: Python :: 3.13",
        "Topic :: Security",
        "Topic :: Internet",
    ],
    keywords="osint shodan fofa censys zoomeye attack-surface asset-discovery cybersecurity cli",
)
