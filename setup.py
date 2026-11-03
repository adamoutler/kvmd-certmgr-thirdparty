from setuptools import setup


setup(
    name="kvmd-certmgr-thirdparty",
    version="0.1.0",
    description="PiKVM - HTTPS & Certificate Authority Manager (third-party)",
    url="https://github.com/adamoutler/kvmd-certmgr-thirdparty",
    license="GPLv3",
    author="Adam Outler",
    packages=["kvmd_certmgr"],
    entry_points={
        "console_scripts": [
            "kvmd-certmgr = kvmd_certmgr.server:main",
        ],
    },
)
