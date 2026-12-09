import logging
from textwrap import wrap

from django.conf import settings
from django.contrib.auth.models import User
from django.core.mail import send_mail
from django.db.models import QuerySet
from django.http import HttpRequest
from django.template.exceptions import TemplateDoesNotExist
from django.template.loader import render_to_string
from django.urls import reverse
from django.utils import translation
from django.utils.translation import gettext_lazy as _

from kamu.models.account import Account
from kamu.models.identity import Identity
from kamu.models.membership import Membership
from kamu.models.role import Requirement, Role
from kamu.utils.generic import create_help_link

logger = logging.getLogger(__name__)


def _send_email(subject: str, message: str, recipient_list: list[str], from_email: str | None = None) -> bool:
    """
    Send email using Django's send_email function, returning success as bool.

    Use TOKEN_FROM_EMAIL as default.
    """
    if not from_email:
        from_email = getattr(settings, "TOKEN_FROM_EMAIL", None)
    if send_mail(subject, message, from_email, recipient_list, fail_silently=True):
        return True
    return False


def _get_link_url(request: HttpRequest | None = None, view_name: str = "front-page") -> str | None:
    """
    Get link URL for email messages.

    Use base from the settings if available, otherwise build from request or return None.
    """
    service_link_url = getattr(settings, "SERVICE_LINK_URL", None)
    if service_link_url:
        return service_link_url + reverse(view_name)
    elif request:
        return request.build_absolute_uri(reverse(view_name))
    return None


def wrap_message(message: str, width: int = 78) -> str:
    """
    Wraps message to 78 characters, preserving long words, like links.
    """
    new_message = []
    for part in message.splitlines():
        new_message.append("\n".join(wrap(part, width=width, break_long_words=False)))
    return "\n".join(new_message)


def send_add_email(membership: Membership) -> bool:
    """
    Send an email notification of the role membership.
    """
    cur_language = translation.get_language()
    if not membership or not membership.identity:
        return False
    send_membership_add_email_to = getattr(settings, "NEW_MEMBERSHIP_NOTIFICATION_RECIPIENTS", "primary")
    if send_membership_add_email_to == "primary":
        address = membership.identity.email_address(unverified=True)
        addresses = [address] if address else []
    elif send_membership_add_email_to == "verified":
        addresses = [address.address for address in membership.identity.email_addresses.filter(verified__isnull=False)]
    elif send_membership_add_email_to == "all":
        addresses = [address.address for address in membership.identity.email_addresses.all()]
    else:
        addresses = []
    if not addresses:
        return False
    lang = membership.identity.preferred_language
    inviter = membership.inviter.get_full_name() if membership.inviter else None
    try:
        translation.activate(lang)
        subject = render_to_string("email/membership_add_subject.txt")
        message = render_to_string(
            "email/membership_add_message.txt",
            {
                "inviter": inviter,
                "role": membership.role.name(),
                "service_link": getattr(settings, "SERVICE_LINK_URL", ""),
            },
        )
    finally:
        translation.activate(cur_language)
    return _send_email(subject, wrap_message(message), recipient_list=addresses)


def send_notify_approvers_email(membership: Membership, member_list: list[str] | None = None) -> bool:
    """
    Send an email notification to role notification address about the new membership invite requiring approval.
    """
    cur_language = translation.get_language()
    if not membership or not membership.role.notification_email_address:
        return False
    lang = membership.role.notification_language
    inviter = membership.inviter.get_full_name() if membership.inviter else None
    try:
        translation.activate(lang)
        if member_list and len(member_list) > 1:
            member = _("%(number)s new members") % {"number": len(member_list)}
        else:
            member = (
                membership.identity.display_name() if membership.identity else str(membership.invite_email_address)
            )
        subject = render_to_string(
            "email/membership_require_approval_role_subject.txt",
            {
                "role": membership.role.name(),
            },
        )
        message = render_to_string(
            "email/membership_require_approval_role_message.txt",
            {
                "inviter": inviter,
                "member": member,
                "role": membership.role.name(),
                "service_link": getattr(settings, "SERVICE_LINK_URL", ""),
            },
        )
    except TemplateDoesNotExist:
        return False
    finally:
        translation.activate(cur_language)
    return _send_email(subject, wrap_message(message), recipient_list=[membership.role.notification_email_address])


def create_invite_message(
    role: Role, inviter: str, token: str, invite_text: str, lang: str = "en", request: HttpRequest | None = None
) -> tuple[str, str]:
    """
    Create an invitation message for the membership.
    """
    cur_language = translation.get_language()
    link_url = _get_link_url(request, "login-invite")
    try:
        translation.activate(lang)
        subject = render_to_string("email/invite_email_subject.txt")
        message = render_to_string(
            "email/invite_email_message.txt",
            {
                "inviter": inviter,
                "role": role.name(),
                "invite_text": invite_text,
                "token": token,
                "link_url": link_url,
            },
        )
    finally:
        translation.activate(cur_language)
    return subject, message


def send_invite_email(
    membership: Membership,
    token: str,
    address: str,
    invite_text: str,
    lang: str = "en",
    request: HttpRequest | None = None,
) -> bool:
    """
    Send a role invite by email.
    """
    inviter = membership.inviter.get_full_name() if membership.inviter else ""
    role = membership.role
    subject, message = create_invite_message(role, inviter, token, invite_text, lang, request)
    return _send_email(subject, wrap_message(message), recipient_list=[address])


def send_verification_email(
    token: str, email_address: str, lang: str = "en", template: str = "verification_email"
) -> bool:
    """
    Send a verification email.
    """

    cur_language = translation.get_language()
    try:
        translation.activate(lang)
        subject = render_to_string(f"email/{template}_subject.txt")
        message = render_to_string(f"email/{template}_message.txt", {"token": token})
    except TemplateDoesNotExist as e:
        logger.error("Template does not exist: %s", e)
        return False
    finally:
        translation.activate(cur_language)
    return _send_email(subject, wrap_message(message), recipient_list=[email_address])


def send_expiration_notification_to_member(membership: Membership, email_address: str, lang: str = "en") -> bool:
    """
    Send a verification email.
    """

    inviter = membership.inviter.get_full_name() if membership.inviter else None
    approver = membership.approver.get_full_name() if membership.approver else None
    cur_language = translation.get_language()
    try:
        translation.activate(lang)
        subject = render_to_string("email/expire_notification_member_subject.txt")
        message = render_to_string(
            "email/expire_notification_member_message.txt",
            {
                "role": membership.role.name(),
                "expire_date": membership.expire_date,
                "inviter": inviter,
                "approver": approver,
                "service_link": getattr(settings, "SERVICE_LINK_URL", ""),
            },
        )
    except TemplateDoesNotExist:
        return False
    finally:
        translation.activate(cur_language)
    return _send_email(subject, wrap_message(message), recipient_list=[email_address])


def send_expiration_notification_to_role(
    role: Role, memberships: QuerySet[Membership], email_address: str, lang: str = "en"
) -> bool:
    """
    Send a verification email.
    """

    cur_language = translation.get_language()
    try:
        translation.activate(lang)
        subject = render_to_string("email/expire_notification_role_subject.txt", {"role": role.name()})
        message = render_to_string(
            "email/expire_notification_role_message.txt",
            {
                "role": role.name(),
                "number_of_memberships": memberships.count(),
                "service_link": getattr(settings, "SERVICE_LINK_URL", ""),
            },
        )
    except TemplateDoesNotExist:
        return False
    finally:
        translation.activate(cur_language)
    return _send_email(subject, wrap_message(message), recipient_list=[email_address])


def send_approval_notification_to_member(membership: Membership, email_address: str, lang: str = "en") -> bool:
    """
    Send an approval notification email to the member.
    """

    inviter = membership.inviter.get_full_name() if membership.inviter else None
    approver = membership.approver.get_full_name() if membership.approver else None
    cur_language = translation.get_language()
    try:
        translation.activate(lang)
        subject = render_to_string("email/membership_approved_member_subject.txt")
        message = render_to_string(
            "email/membership_approved_member_message.txt",
            {
                "role": membership.role.name(),
                "approver": approver,
                "inviter": inviter,
                "service_link": getattr(settings, "SERVICE_LINK_URL", ""),
            },
        )
    except TemplateDoesNotExist:
        return False
    finally:
        translation.activate(cur_language)
    return _send_email(subject, wrap_message(message), recipient_list=[email_address])


def send_cancellation_notification_to_member(membership: Membership, email_address: str, lang: str = "en") -> bool:
    """
    Send a cancellation notification email to the member.
    """

    inviter = membership.inviter.get_full_name() if membership.inviter else None
    approver = membership.approver.get_full_name() if membership.approver else None
    cur_language = translation.get_language()
    try:
        translation.activate(lang)
        if membership.approver:
            subject = render_to_string("email/membership_cancelled_member_subject.txt")
            message = render_to_string(
                "email/membership_cancelled_member_message.txt",
                {
                    "role": membership.role.name(),
                    "approver": approver,
                    "inviter": inviter,
                    "contact_email": getattr(settings, "SERVICE_CONTACT_EMAIL", ""),
                },
            )
        else:
            subject = render_to_string("email/membership_rejected_member_subject.txt")
            message = render_to_string(
                "email/membership_rejected_member_message.txt",
                {
                    "role": membership.role.name(),
                    "inviter": inviter,
                    "contact_email": getattr(settings, "SERVICE_CONTACT_EMAIL", ""),
                },
            )
    except TemplateDoesNotExist:
        return False
    finally:
        translation.activate(cur_language)
    return _send_email(subject, wrap_message(message), recipient_list=[email_address])


def _send_approval_notification_to_inviter(
    membership: Membership,
    approver: User,
    subject_template: str = "",
    message_template: str = "",
) -> bool:
    inviter_identity = (
        membership.inviter.identity if membership.inviter and hasattr(membership.inviter, "identity") else None
    )
    approver_identity = approver.identity if approver and hasattr(approver, "identity") else None
    if not inviter_identity or not approver_identity:
        return False
    inviter_email = inviter_identity.email_address()
    if not inviter_email:
        return False
    cur_language = translation.get_language()
    try:
        translation.activate(inviter_identity.preferred_language)
        subject = render_to_string(subject_template)
        message = render_to_string(
            message_template,
            {
                "role": membership.role.name(),
                "approver": approver_identity.display_name(),
                "invited": (
                    membership.identity.display_name()
                    if membership.identity
                    else f"{membership.invite_given_name} {membership.invite_surname}"
                ),
            },
        )
    except TemplateDoesNotExist as e:
        logger.error("Template does not exist: %s", e)
        return False
    finally:
        translation.activate(cur_language)
    return _send_email(subject, wrap_message(message), recipient_list=[inviter_email])


def send_approval_notification_to_inviter(membership: Membership) -> bool:
    """
    Send an approval notification email to the inviter.
    """
    if not membership.approver:
        return False
    return _send_approval_notification_to_inviter(
        membership,
        membership.approver,
        subject_template="email/membership_approved_inviter_subject.txt",
        message_template="email/membership_approved_inviter_message.txt",
    )


def send_rejection_notification_to_inviter(membership: Membership, actor: User) -> bool:
    """
    Send a rejection notification email to the inviter.
    """

    return _send_approval_notification_to_inviter(
        membership,
        actor,
        subject_template="email/membership_rejected_inviter_subject.txt",
        message_template="email/membership_rejected_inviter_message.txt",
    )


def send_primary_email_changed_notification(
    identity: Identity, email_address: str, new_address: str, actor_self: bool = True
) -> bool:
    """
    Send a notification when user's primary email changes.
    """

    lang = identity.preferred_language
    if email_address:
        cur_language = translation.get_language()
        try:
            translation.activate(lang)
            subject = render_to_string("email/primary_email_changed_subject.txt")
            message = render_to_string(
                "email/primary_email_changed_message.txt",
                {
                    "display_name": identity.display_name(),
                    "actor_self": actor_self,
                    "new_address": new_address,
                },
            )
        except TemplateDoesNotExist:
            return False
        finally:
            translation.activate(cur_language)
        return _send_email(subject, wrap_message(message), recipient_list=[email_address])
    return False


def send_account_creation_notification(account: Account) -> bool:
    """
    Send a notification about a created user account to identity.
    """

    lang = account.identity.preferred_language
    email_address = account.identity.email_address()
    if email_address:
        cur_language = translation.get_language()
        try:
            translation.activate(lang)
            subject = render_to_string("email/account_created_subject.txt")
            message = render_to_string(
                "email/account_created_message.txt",
                {"uid": account.uid, "help_link": create_help_link(getattr(settings, "HELP_LINK_ACCOUNT", ""), lang)},
            )
        except TemplateDoesNotExist:
            return False
        finally:
            translation.activate(cur_language)
        return _send_email(subject, wrap_message(message), recipient_list=[email_address])
    return False


def send_account_password_reset_notification(account: Account) -> bool:
    """
    Send a notification about a reset password for user account's Identity.
    """

    lang = account.identity.preferred_language
    email_address = account.identity.email_address()
    if email_address:
        cur_language = translation.get_language()
        try:
            translation.activate(lang)
            subject = render_to_string(
                "email/account_password_reset_subject.txt",
                {
                    "uid": account.uid,
                },
            )
            message = render_to_string(
                "email/account_password_reset_message.txt",
                {
                    "uid": account.uid,
                    "help_link": getattr(settings, "HELP_LINK_BASE", ""),
                },
            )
        except TemplateDoesNotExist:
            return False
        finally:
            translation.activate(cur_language)
        return _send_email(subject, wrap_message(message), recipient_list=[email_address])
    return False


def send_missing_requirement_notification(
    requirements: QuerySet[Requirement], email_address: str, lang: str = "en"
) -> bool:
    """
    Send a missing requirements email.
    """
    cur_language = translation.get_language()
    try:
        translation.activate(lang)
        subject = render_to_string("email/missing_requirement_subject.txt")
        message = render_to_string(
            "email/missing_requirement_message.txt",
            {
                "requirements": requirements,
                "service_link": getattr(settings, "SERVICE_LINK_URL", ""),
            },
        )
    except TemplateDoesNotExist:
        return False
    finally:
        translation.activate(cur_language)
    return _send_email(subject, wrap_message(message), recipient_list=[email_address])
