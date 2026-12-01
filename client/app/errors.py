"""Small exception classes. Each carries a clear message for the status line."""


class ClientError(Exception):
    """Base class: str(error) is safe to show to the user."""


class ValidationError(ClientError):
    pass


class CAInfoError(ClientError):
    pass


class NetworkError(ClientError):
    pass


class CertificateError(ClientError):
    pass


class StoreError(ClientError):
    pass


class EncryptionError(ClientError):
    pass


class DecryptionError(ClientError):
    """Part B only: key-file parsing, El Gamal recovery, AES-GCM failures."""
