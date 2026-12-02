"""Cache versioning for the nginx ``auth_request`` media gate.

The gate caches both the ``Media`` state lookup and the per-user allow/deny
decision. A plain TTL would let a media item stay streamable for up to
``X_ACCEL_AUTH_CACHE_SECONDS`` after it is made private, and would let a
revoked share or RBAC membership keep working for the same window.

Instead, every cached decision key embeds a generation value. Writes bump the
generation, which makes all older entries unreachable immediately, without
having to enumerate keys (``delete_pattern`` is backend specific).
"""

from uuid import uuid4

from django.core.cache import cache

MEDIA_GENERATION_KEY = "xaccel:gen:media:{}"
ACCESS_GENERATION_KEY = "xaccel:gen:access"

# Long enough to outlive every decision it namespaces, short enough that keys
# for deleted media do not accumulate forever.
GENERATION_TTL = 60 * 60 * 24 * 30


def _generation(key):
    value = cache.get(key)
    if value is None:
        cache.add(key, "0", timeout=GENERATION_TTL)
        value = cache.get(key, "0")
    return value


def _uid_hex(uid):
    """Media uids reach the gate as hex strings but signals pass UUID objects."""
    uid = getattr(uid, "hex", uid)
    if isinstance(uid, str):
        return uid.replace("-", "")
    return uid


def media_generation(uid):
    """Generation for decisions about one media item."""
    return _generation(MEDIA_GENERATION_KEY.format(_uid_hex(uid)))


def access_generation():
    """Generation for decisions that also depend on RBAC/category state."""
    return _generation(ACCESS_GENERATION_KEY)


def invalidate_media(uid):
    """Drop cached state/decisions for one media item.

    Safe to call from model signals: it only touches the cache.
    """
    uid = _uid_hex(uid)
    if not uid:
        return
    cache.delete("xaccel:state:{}".format(uid))
    cache.set(MEDIA_GENERATION_KEY.format(uid), uuid4().hex, timeout=GENERATION_TTL)


def invalidate_access():
    """Drop every cached decision that depends on RBAC group/category state."""
    cache.set(ACCESS_GENERATION_KEY, uuid4().hex, timeout=GENERATION_TTL)
