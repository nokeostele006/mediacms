from unittest.mock import patch

from django.core.cache import cache
from django.test import TestCase
from rest_framework.throttling import ScopedRateThrottle


class LoginThrottleTest(TestCase):
    def setUp(self):
        cache.clear()
        # SimpleRateThrottle captures the rates dict at import time, so patch
        # the class attribute rather than overriding REST_FRAMEWORK.
        patcher = patch.dict(ScopedRateThrottle.THROTTLE_RATES, {"login": "2/min"})
        patcher.start()
        self.addCleanup(patcher.stop)

    def login(self):
        return self.client.post("/api/v1/login", {"username": "nobody", "password": "wrong"})

    def test_repeated_login_attempts_are_rate_limited(self):
        self.assertEqual(self.login().status_code, 400)
        self.assertEqual(self.login().status_code, 400)
        self.assertEqual(self.login().status_code, 429)
