from datetime import timedelta
from types import SimpleNamespace

from django.core.cache import cache
from django.test import SimpleTestCase, override_settings
from django.utils import timezone

from cms.authentication import token_is_expired
from files.access_cache import (
    access_generation,
    invalidate_access,
    invalidate_media,
    media_generation,
)


class AccessGenerationTest(SimpleTestCase):
    def test_media_generation_changes_when_media_is_invalidated(self):
        uid = "a" * 32
        before = media_generation(uid)
        cache.set(f"xaccel:state:{uid}", ("private", 1), 300)

        invalidate_media(uid)

        self.assertNotEqual(before, media_generation(uid))
        self.assertIsNone(cache.get(f"xaccel:state:{uid}"))

    def test_invalidating_one_media_does_not_touch_another(self):
        first, second = "b" * 32, "c" * 32
        second_generation = media_generation(second)
        invalidate_media(first)
        self.assertEqual(media_generation(second), second_generation)

    def test_access_generation_changes_when_rbac_state_changes(self):
        before = access_generation()
        invalidate_access()
        self.assertNotEqual(before, access_generation())


class TokenExpiryTest(SimpleTestCase):
    def token(self, age):
        return SimpleNamespace(created=timezone.now() - age)

    @override_settings(AUTH_TOKEN_TTL=60)
    def test_old_token_is_expired(self):
        self.assertTrue(token_is_expired(self.token(timedelta(seconds=61))))

    @override_settings(AUTH_TOKEN_TTL=60)
    def test_fresh_token_is_not_expired(self):
        self.assertFalse(token_is_expired(self.token(timedelta(seconds=59))))

    @override_settings(AUTH_TOKEN_TTL=None)
    def test_expiry_can_be_disabled(self):
        self.assertFalse(token_is_expired(self.token(timedelta(days=3650))))
