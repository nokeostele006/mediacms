from django.core.cache import cache
from django.test import TestCase, override_settings

from files.models import Category, MediaPermission
from files.tests.media_utils import create_media
from rbac.models import RBACGroup, RBACMembership
from users.models import User

MEDIA_AUTH_URL = "/api/v1/media-auth"


class MediaAuthCacheInvalidationTest(TestCase):
    def setUp(self):
        cache.clear()
        self.owner = User.objects.create_user(username="owner", password="secret")
        self.viewer = User.objects.create_user(username="viewer", password="secret")
        self.media = create_media(self.owner, state="public")
        self.path = f"/media/hls/{self.media.uid.hex}/index.m3u8"

    def decide(self, client=None):
        client = client or self.client
        return client.get(MEDIA_AUTH_URL, HTTP_X_ORIGINAL_URI=self.path).status_code

    def test_embed_page_remains_frameable(self):
        response = self.client.get(f"/embed?m={self.media.friendly_token}")
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("X-Frame-Options", response)

    def test_making_media_private_revokes_access_immediately(self):
        self.assertEqual(self.decide(), 204)

        self.media.state = "private"
        self.media.save()

        self.assertEqual(self.decide(), 403)

    def test_removing_share_revokes_access_immediately(self):
        self.media.state = "private"
        self.media.save()
        permission = MediaPermission.objects.create(owner_user=self.owner, user=self.viewer, media=self.media, permission="viewer")

        self.client.force_login(self.viewer)
        self.assertEqual(self.decide(), 204)

        permission.delete()

        self.assertEqual(self.decide(), 403)

    @override_settings(USE_RBAC=True)
    def test_removing_rbac_membership_revokes_access_immediately(self):
        self.media.state = "private"
        self.media.save()
        category = Category.objects.create(title="Course")
        self.media.category.add(category)
        group = RBACGroup.objects.create(name="Students")
        group.categories.add(category)
        membership = RBACMembership.objects.create(user=self.viewer, rbac_group=group)

        self.client.force_login(self.viewer)
        self.assertEqual(self.decide(), 204)

        membership.delete()

        self.assertEqual(self.decide(), 403)
