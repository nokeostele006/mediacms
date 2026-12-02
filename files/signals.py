"""Signals that keep the media authorization cache honest.

Without these, a media item that is switched to private, a share that is
removed, or an RBAC membership that is revoked would remain streamable until
``X_ACCEL_AUTH_CACHE_SECONDS`` elapsed.
"""

from django.db import transaction
from django.db.models.signals import m2m_changed, post_delete, post_save
from django.dispatch import receiver

from .access_cache import invalidate_access, invalidate_media
from .models import Category, Media, MediaPermission


@receiver(post_save, sender=Media)
@receiver(post_delete, sender=Media)
def media_access_changed(sender, instance, **kwargs):
    uid = instance.uid
    invalidate_media(uid)
    # A concurrent request can repopulate the cache from pre-commit state
    # between the immediate bump and the commit; bump again once it lands.
    transaction.on_commit(lambda: invalidate_media(uid))


@receiver(post_save, sender=MediaPermission)
@receiver(post_delete, sender=MediaPermission)
def media_permission_changed(sender, instance, **kwargs):
    # Permission rows are often changed in bulk with queryset operations; a
    # global bump avoids one Media lookup per row. Shares change rarely enough
    # that this stays cheaper than the cache churn it prevents.
    invalidate_access()
    transaction.on_commit(invalidate_access)


@receiver(m2m_changed, sender=Media.category.through)
def media_category_changed(sender, instance, action, **kwargs):
    # Category membership can grant (or remove) RBAC access to the media.
    if action in ("post_add", "post_remove", "post_clear"):
        uid = instance.uid
        invalidate_media(uid)
        invalidate_access()
        transaction.on_commit(lambda: invalidate_media(uid))
        transaction.on_commit(invalidate_access)


@receiver(post_save, sender=Category)
@receiver(post_delete, sender=Category)
def category_changed(sender, instance, **kwargs):
    # Category posters are authorized through the same cache; their RBAC flag
    # and existence are part of the decision.
    invalidate_access()
    transaction.on_commit(invalidate_access)
