"""
setup.py — Reverse-RAG package installation.
For development: pip install -e .
"""
from setuptools import setup, find_packages

setup(
    name="reverse-rag",
    version="0.1.0",
    description="Research prototype of a RAG pipeline that masks sensitive text locally before calling an LLM",
    author="Reverse-RAG Contributors",
    python_requires=">=3.10",
    packages=find_packages(exclude=["tests*", "docs*", "data*"]),
    install_requires=[
        "cryptography>=42.0.0",
        "numpy>=1.26.0",
    ],
    extras_require={
        "full": [
            "torch>=2.1.0",
            "sentence-transformers>=2.6.0",
            "opacus>=1.4.0",
            "chromadb>=0.4.22",
            "faiss-cpu>=1.7.4",
            "llama-index>=0.10.0",
            "pypdf>=4.1.0",
            "python-docx>=1.1.0",
            "structlog>=24.1.0",
            "rich>=13.7.0",
        ],
        "dev": [
            "pytest>=8.0.0",
            "pytest-asyncio>=0.23.0",
            "pytest-cov>=4.1.0",
            "mypy>=1.8.0",
        ],
    },
    entry_points={
        "console_scripts": [
            "reverse-rag=src.pipeline:main",
        ],
    },
    classifiers=[
        "Development Status :: 3 - Alpha",
        "Intended Audience :: Developers",
        "Topic :: Security :: Cryptography",
        "Topic :: Scientific/Engineering :: Artificial Intelligence",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
    ],
)
