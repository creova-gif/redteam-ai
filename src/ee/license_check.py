"""Open-core license attestation for the ``ee/`` enterprise tier.

License model (see ``LICENSE``): ee/ is source-available for local
development and testing; **production use** requires a valid
``REDTEAM_LICENSE_KEY``. The console is a local tool, so ee routes stay
functional without a key — but every artifact the pack produces stamps
``licensed`` on itself, so an unlicensed production report can never
silently masquerade as licensed output.

Honesty boundary: this is *key-format* validation (prefix + length),
not server-side verification. ``licensed: true`` means a key-shaped
value was present at report time, nothing more.
"""

import os

_KEY_ENV = "REDTEAM_LICENSE_KEY"
_KEY_PREFIX = "rt_ent_"
_KEY_MIN_LEN = 24

UNLICENSED_NOTE = (
    "source-available for local development/testing; production use "
    "requires a valid REDTEAM_LICENSE_KEY"
)


def has_enterprise_license() -> bool:
    key = os.getenv(_KEY_ENV, "").strip()
    return key.startswith(_KEY_PREFIX) and len(key) >= _KEY_MIN_LEN
