from datetime import timedelta

from django.utils import timezone
from rest_framework.authtoken.models import Token
from rest_framework.test import APITestCase

from users.models import User


class TokenExpiryApiTest(APITestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="token-user", password="secret")
        self.token = Token.objects.create(user=self.user)

    def whoami(self):
        self.client.credentials(HTTP_AUTHORIZATION=f"Token {self.token.key}")
        return self.client.get("/api/v1/whoami")

    def test_expired_token_is_rejected_and_deleted(self):
        Token.objects.filter(pk=self.token.pk).update(created=timezone.now() - timedelta(days=31))
        # SessionAuthentication is listed first, so DRF cannot advertise a
        # Token challenge and reports 403 rather than 401 for this failure.
        self.assertIn(self.whoami().status_code, (401, 403))
        self.assertFalse(Token.objects.filter(pk=self.token.pk).exists())

    def test_fresh_token_is_accepted(self):
        self.assertEqual(self.whoami().status_code, 200)
