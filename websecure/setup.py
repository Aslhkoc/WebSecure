import re
from pathlib import Path
from setuptools import setup, find_packages

ROOT = Path(__file__).parent
# Surumun tek kaynagi websecure/__init__.py -> __version__ (paketi import etmeden okunur)
VERSION = re.search(r'^__version__ = "([^"]+)"', (ROOT / "__init__.py").read_text(encoding="utf-8"), re.M).group(1)
README = (ROOT / "README.md").read_text(encoding="utf-8") if (ROOT / "README.md").exists() else ""

if __name__ == "__main__":
    setup(
        name="websecure-scanner",
        version=VERSION,
        description="Hybrid web security scanner",
        long_description=README,
        long_description_content_type="text/markdown",
        python_requires=">=3.10",
        package_dir={"": "."},
        packages=find_packages(
            where=".",
            include=["*"],
            exclude=["tests*", "docs*", "dist*", "build*"]
        ),
        include_package_data=True,
        package_data={
            "websecure": [
                "config/profiles/*.yml",
                "config/profiles/*.yaml",
                "config/playbooks/*.yml",
                "config/playbooks/*.yaml",
            ],
        },
        install_requires=[
            "regex>=2024.4.16",
            "requests>=2.32.0",
            "beautifulsoup4>=4.12.2",
            "lxml>=5.2.2",
            "tldextract>=5.1.2",
            "cryptography>=42.0.0",
            "jinja2>=3.1.0",
            "cvss>=3.2",
            "pyyaml>=6.0",        # scan profiles + playbooks (ProfileLoader)
        ],
        entry_points={
            "console_scripts": [
                "websecure=websecure.cli.commands:cli_entry",
            ],
        },
        extras_require={
            "js": ["playwright>=1.46.0"],
            "selenium": ["selenium>=4.23.1", "webdriver-manager>=4.0.2"],
            "speed": ["python-Levenshtein>=0.25.0"],
            "pdf": ["weasyprint>=61.0"],
            # WAF bypass: curl_cffi en kritik bileşen (JA3/JA4 TLS taklidi)
            "bypass": [
                "curl-cffi>=0.6.0",
                "tls-client>=1.0.1",
                "cloudscraper>=1.2.71",
            ],
            # SOCKS5 proxy desteği (residential proxy pool için)
            "proxies": [
                "requests[socks]>=2.32.0",
                "PySocks>=1.7.1",
            ],
            "tui": ["rich>=13.0.0"],
            # Derin TLS analizi (sslyze/nassl native) — opsiyonel; yoksa tls.py zarifçe atlar
            "tls": ["pyOpenSSL>=24.0.0", "sslyze>=6.0.0"],
            "full": [
                "playwright>=1.46.0",
                "weasyprint>=61.0",
                "pyOpenSSL>=24.0.0",
                "sslyze>=6.0.0",
                "curl-cffi>=0.6.0",
                "tls-client>=1.0.1",
                "cloudscraper>=1.2.71",
                "requests[socks]>=2.32.0",
                "PySocks>=1.7.1",
                "rich>=13.0.0",
            ],
        },
    )
