"""ModelSeal: integrity verification for deployed ML model files.

Components (see README.md):
    chunker   - reads a model file as fixed-size chunks and hashes them
    manifest  - builds, signs (HMAC-SHA256), saves and loads manifests
    verifier  - full verification of a model file against a signed manifest
    spotcheck - budgeted sampling verification (Week 2, experimental)
    cli       - command line entry point
"""

__version__ = "0.1.0"
