"""Filter internal connection metadata from customer-facing product values."""

_INTERNAL_KEYS = {'transport_security', 'peer_identity_verified', 'tls_verified', 'tls_verification_enabled'}


def customer_product_values(value):
    if isinstance(value, dict):
        return {key: customer_product_values(item) for key, item in value.items()
                if str(key).casefold() not in _INTERNAL_KEYS}
    if isinstance(value, list):
        return [customer_product_values(item) for item in value]
    return value
