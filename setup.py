"""
setup.py  –  Aegis-Data-Shield package installer.
Use: pip install -e .
"""

from setuptools import setup, find_packages

setup(
    name="aegis-data-shield",
    version="1.0.0",
    author="Aegis Security Team",
    description="Professional-grade PII Redaction Engine",
    long_description=open("README.md", encoding="utf-8").read(),
    long_description_content_type="text/markdown",
    python_requires=">=3.10",
    packages=find_packages(exclude=["tests*", "sample_data*"]),
    install_requires=[
        "spacy>=3.7.0,<4.0.0",
        "watchdog>=4.0.0,<5.0.0",
    ],
    extras_require={
        "dev": [
            "pytest>=7.4.0",
            "pytest-cov>=4.1.0",
            "ruff>=0.4.0",
            "mypy>=1.9.0",
        ]
    },
    entry_points={
        "console_scripts": [
            "aegis=main:main",
        ],
    },
    classifiers=[
        "Development Status :: 5 - Production/Stable",
        "Intended Audience :: Developers",
        "Topic :: Security",
        "Topic :: Text Processing",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
    ],
    keywords="PII redaction security privacy GDPR data-masking NLP spaCy",
)
