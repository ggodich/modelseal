"""Exception types shared by all ModelSeal components."""


class ModelSealError(Exception):
    """Base class for all ModelSeal errors."""


class ManifestFormatError(ModelSealError):
    """The manifest file is not valid JSON or misses required fields."""


class ManifestSignatureError(ModelSealError):
    """The manifest has no signature or the signature does not match."""
