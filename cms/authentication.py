from datetime import timedelta

from django.conf import settings
from django.utils import timezone
from rest_framework import authentication, exceptions

NOT_APPROVED_MESSAGE = "User account not approved."
TOKEN_EXPIRED_MESSAGE = "Token has expired."


def token_is_expired(token):
    """True when the token is older than ``settings.AUTH_TOKEN_TTL`` seconds."""
    ttl = getattr(settings, "AUTH_TOKEN_TTL", None)
    if not ttl:
        return False
    return token.created < timezone.now() - timedelta(seconds=ttl)


def ensure_approved(user):
    if settings.USERS_NEEDS_TO_BE_APPROVED and not user.is_superuser and not getattr(user, "is_approved", False):
        raise exceptions.PermissionDenied(NOT_APPROVED_MESSAGE)


class ApprovalRequiredMixin:
    def authenticate(self, request):
        result = super().authenticate(request)
        if result is not None:
            ensure_approved(result[0])
        return result


class SessionAuthentication(ApprovalRequiredMixin, authentication.SessionAuthentication):
    pass


class BasicAuthentication(ApprovalRequiredMixin, authentication.BasicAuthentication):
    pass


class TokenAuthentication(ApprovalRequiredMixin, authentication.TokenAuthentication):
    def authenticate(self, request):
        result = super().authenticate(request)
        if result is None:
            return None
        token = result[1]
        if token_is_expired(token):
            token.delete()
            raise exceptions.AuthenticationFailed(TOKEN_EXPIRED_MESSAGE)
        return result


class GlobalLoginRequiredAuthentication(authentication.BaseAuthentication):
    def authenticate(self, request):
        if not settings.GLOBAL_LOGIN_REQUIRED:
            return None
        view = (getattr(request, "parser_context", None) or {}).get("view")
        if getattr(view, "global_login_exempt", False):
            return None
        raise exceptions.NotAuthenticated()
