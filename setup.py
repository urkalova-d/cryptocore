from setuptools import setup, find_packages

setup(
    name="cryptocore",
    version="1.0.0",
    description="AES-128 ECB/CBC/CFB/OFB/CTR/GCM encryption/decryption, SHA-256/SHA3-256 hashing, HMAC/CMAC and PBKDF2 key derivation CLI tool",
    packages=find_packages(exclude=["tests", "tests.*"]),
    install_requires=[
        "pycryptodome>=3.19,<4",
    ],
    entry_points={
        "console_scripts": [
            "cryptocore=src.main:main",
        ],
    },
    python_requires=">=3.8",
)
