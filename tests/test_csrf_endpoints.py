from django.test import Client, TestCase

from users.models import User

CSRF_TOKEN = "a" * 32


class MutatingMediaEndpointsRequireCsrfTest(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="csrf-user", password="secret")
        self.client = Client(enforce_csrf_checks=True)
        self.client.force_login(self.user)

    def post(self, path, csrf=False):
        headers = {"HTTP_X_CSRFTOKEN": CSRF_TOKEN} if csrf else {}
        if csrf:
            self.client.cookies["csrftoken"] = CSRF_TOKEN
        return self.client.post(path, data="{}", content_type="application/json", **headers)

    def test_chapters_rejects_post_without_csrf_token(self):
        self.assertEqual(self.post("/api/v1/media/nope/chapters").status_code, 403)

    def test_chapters_accepts_post_with_csrf_token(self):
        self.assertNotEqual(self.post("/api/v1/media/nope/chapters", csrf=True).status_code, 403)

    def test_trim_video_rejects_post_without_csrf_token(self):
        self.assertEqual(self.post("/api/v1/media/nope/trim_video").status_code, 403)

    def test_trim_video_accepts_post_with_csrf_token(self):
        self.assertNotEqual(self.post("/api/v1/media/nope/trim_video", csrf=True).status_code, 403)

    def test_media_share_rejects_post_without_csrf_token(self):
        self.assertEqual(self.post("/api/v1/media/nope/share").status_code, 403)

    def test_media_share_accepts_post_with_csrf_token(self):
        self.assertNotEqual(self.post("/api/v1/media/nope/share", csrf=True).status_code, 403)
