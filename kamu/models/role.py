"""
Role models.
"""

from __future__ import annotations

import re
from enum import Enum, EnumMeta
from typing import TYPE_CHECKING

from django.conf import settings
from django.contrib.auth.models import User as UserType
from django.core.exceptions import FieldDoesNotExist, ValidationError
from django.db import models
from django.db.models import Q
from django.urls import reverse
from django.utils import timezone
from django.utils.translation import get_language
from django.utils.translation import gettext_lazy as _
from django_stubs_ext import StrOrPromise

from kamu.models.organisation import Organisation
from kamu.validators.role import validate_role_hierarchy

if TYPE_CHECKING:
    from kamu.models.identity import Identity as IdentityType
    from kamu.models.membership import Membership as MembershipType


class Role(models.Model):
    """
    Stores a role, related to self, :class:`django.contrib.auth.models.Group`, :class:`kamu.models.role.Permission`.,
    :class:`kamu.models.role.Requirement` and :class:`kamu.models.organisation.Organisation`.
    """

    LANG_CHOICES = (
        ("en", _("English")),
        ("fi", _("Finnish")),
        ("sv", _("Swedish")),
    )

    identifier = models.CharField(max_length=50, unique=True, verbose_name=_("Role identifier"))
    name_fi = models.CharField(max_length=200, verbose_name=_("Role name (fi)"))
    name_en = models.CharField(max_length=200, verbose_name=_("Role name (en)"))
    name_sv = models.CharField(max_length=200, verbose_name=_("Role name (sv)"))
    description_fi = models.TextField(verbose_name=_("Role description (fi)"))
    description_en = models.TextField(verbose_name=_("Role description (en)"))
    description_sv = models.TextField(verbose_name=_("Role description (sv)"))

    parent = models.ForeignKey("self", null=True, blank=True, default=None, on_delete=models.SET_NULL)

    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True)
    organisation = models.ForeignKey(
        Organisation, on_delete=models.SET_NULL, null=True, blank=True, verbose_name=_("Organisation unit")
    )
    notification_email_address = models.EmailField(blank=True, null=True, verbose_name=_("Notification email address"))
    notification_language = models.CharField(
        max_length=2,
        choices=LANG_CHOICES,
        default="en",
        verbose_name=_("Notification language"),
    )
    inviters = models.ManyToManyField(
        "auth.Group", related_name="role_inviters", verbose_name=_("Inviter groups"), blank=True
    )
    approvers = models.ManyToManyField(
        "auth.Group", related_name="role_approvers", verbose_name=_("Approver groups"), blank=True
    )

    permissions = models.ManyToManyField("kamu.Permission", verbose_name=_("Permissions"), blank=True)
    requirements = models.ManyToManyField(
        "kamu.Requirement", related_name="role_requirements", verbose_name=_("Requirements"), blank=True
    )

    iam_group = models.CharField(max_length=100, blank=True, verbose_name=_("IAM Group"))

    require_sms_verification = models.BooleanField(default=False, verbose_name=_("Requires SMS verification"))
    maximum_duration = models.IntegerField(verbose_name=_("Maximum duration (days)"))

    purge_delay = models.IntegerField(
        verbose_name=_("Purge delay (days)"),
        help_text=_("Grace period from membership expiration to purge (days)"),
        blank=True,
        null=True,
    )

    created_at = models.DateTimeField(default=timezone.now, verbose_name=_("Created at"))
    updated_at = models.DateTimeField(auto_now=True, verbose_name=_("Updated at"))

    class Meta:
        permissions = [
            ("search_roles", "Can search roles"),
        ]
        verbose_name = _("Role")
        verbose_name_plural = _("Roles")

    def __str__(self) -> str:
        return self.name()

    def name(self, lang: str | None = None) -> str:
        """
        Returns Role name in a given language (defaulting current language, or English).
        """
        if not lang:
            lang = get_language()
        if lang == "fi":
            return self.name_fi
        elif lang == "sv":
            return self.name_sv
        else:
            return self.name_en

    def description(self, lang: str | None = None) -> str:
        """
        Returns Role description in a given language (defaulting current language, or English).
        """
        if not lang:
            lang = get_language()
        if lang == "fi":
            return self.description_fi
        elif lang == "sv":
            return self.description_sv
        else:
            return self.description_en

    @staticmethod
    def get_ordering_by_name() -> list[str]:
        """
        Order by name in current language.
        """
        lang = get_language()
        if lang == "fi":
            return ["name_fi"]
        elif lang == "sv":
            return ["name_sv"]
        else:
            return ["name_en"]

    def log_values(self) -> dict[str, str | int]:
        """
        Return values for audit log.
        """
        return {
            "role_id": self.pk,
            "role": self.identifier,
        }

    def clean(self) -> None:
        """
        Validates role data.
        """
        if self.parent:
            validate_role_hierarchy(ValidationError, self, self.parent)
        self.clean_iam_group()

    def clean_iam_group(self) -> None:
        """
        Checks maximum length for IAM group name and that is alphanumeric and contains only
        lowercase letters, numbers and hyphens.
        """
        if not self.iam_group:
            return
        iam_group_max_length = getattr(settings, "ROLE_IAM_GROUP_MAX_LENGTH", 32)
        if len(self.iam_group) > iam_group_max_length:
            raise ValidationError(
                {
                    "iam_group": _("IAM Group must be at most %(max_length)d characters long.")
                    % {"max_length": iam_group_max_length}
                }
            )
        disallowed_character_regex = getattr(settings, "ROLE_IAM_GROUP_DISALLOWED_CHARACTER_REGEX", r"[^-0-9a-z]")
        if re.search(disallowed_character_regex, self.iam_group):
            raise ValidationError(
                {"iam_group": _("IAM Group must contain only lowercase letters, numbers and hyphens.")}
            )

    def get_absolute_url(self) -> str:
        """
        Returns url to current role's detail view.
        """
        return reverse("role-detail", kwargs={"pk": self.pk})

    def get_role_hierarchy(self) -> models.QuerySet[Role]:
        """
        Returns a hierarchy of all roles, following parents until maximum depth is reached.

        Role modification is validated against a circular hierarchy, but preparing for it anyway.
        """
        role = self
        all_role_ids = {self.pk}
        depth = 1
        while role.parent and depth < settings.ROLE_HIERARCHY_MAXIMUM_DEPTH:
            role = role.parent
            all_role_ids.add(role.pk)
            depth += 1
        return Role.objects.filter(pk__in=all_role_ids)

    def get_role_hierarchy_subroles(self) -> models.QuerySet[Role]:
        """
        Returns a hierarchy of all roles, following subroles until maximum depth is reached.

        Role modification is validated against a circular hierarchy, but preparing for it anyway.
        """
        all_role_ids = {self.pk}
        current_ids = {self.pk}
        depth = 1
        while current_ids and depth < settings.ROLE_HIERARCHY_MAXIMUM_DEPTH:
            current_ids = set(Role.objects.filter(parent_id__in=current_ids).values_list("pk", flat=True))
            all_role_ids.update(current_ids)
            depth += 1
        return Role.objects.filter(pk__in=all_role_ids)

    def get_permissions(self) -> models.QuerySet[Permission]:
        """
        Returns combined permissions of all distinct roles in hierarchy.
        """
        roles = self.get_role_hierarchy()
        return Permission.objects.filter(role__in=roles).distinct()

    @property
    def allowed_kamu_creatable_account_types(self) -> list[str]:
        """
        Returns a list of Kamu account types if the role allows Kamu creatable account.
        """
        account_actions = getattr(settings, "ACCOUNT_ACTIONS", {})
        kamu_account_types = [acc for acc in account_actions.keys() if account_actions[acc] == "create"]
        allowed_types = (
            self.get_permissions()
            .filter(type=Permission.Type.ACCOUNT, value__in=kamu_account_types)
            .values_list("value", flat=True)
        )
        if allowed_types:
            return list(allowed_types)
        return []

    @property
    def allowed_external_account_types(self) -> list[str]:
        """
        Returns a list of external account types if the role allows external account.
        """
        account_actions = getattr(settings, "ACCOUNT_ACTIONS", {})
        external_account_types = [ext for ext in account_actions.keys() if account_actions[ext] != "create"]
        allowed_types = (
            self.get_permissions()
            .filter(type=Permission.Type.ACCOUNT, value__in=external_account_types)
            .values_list("value", flat=True)
        )
        if allowed_types:
            return list(allowed_types)
        return []

    def get_requirements(self) -> models.QuerySet[Requirement]:
        """
        Returns combined requirements of all distinct roles and permissions in hierarchy.
        """
        roles = self.get_role_hierarchy()
        permissions = Permission.objects.filter(role__in=roles).distinct()
        return Requirement.objects.filter(
            Q(role_requirements__in=roles) | Q(permission_requirements__in=permissions)
        ).distinct()

    def get_cost(self) -> int:
        """
        Returns combined cost of all distinct permissions in hierarchy.
        """
        roles = self.get_role_hierarchy()
        cost = Permission.objects.filter(role__in=roles).distinct().aggregate(models.Sum("cost"))["cost__sum"]
        return cost if cost else 0

    def get_role_memberships(self, roles: models.QuerySet[Role]) -> models.QuerySet[MembershipType]:
        """
        Returns combined Active memberships for all roles in given role queryset.
        """
        from kamu.models.membership import Membership

        return Membership.objects.filter(
            role__in=roles,
            start_date__lte=timezone.now(),
            expire_date__gte=timezone.now(),
            status=Membership.Status.ACTIVE,
        )

    def get_hierarchy_memberships(self) -> models.QuerySet[MembershipType]:
        """
        Returns all active memberships in the role hierarchy. Including current role and all parent roles.
        """
        roles = self.get_role_hierarchy()
        return self.get_role_memberships(roles)

    def get_hierarchy_memberships_subroles(self) -> models.QuerySet[MembershipType]:
        """
        Returns all active memberships in the role hierarchy, starting from the current role and finding subroles.
        """
        roles = self.get_role_hierarchy_subroles()
        return self.get_role_memberships(roles)

    def is_approver(self, user: UserType) -> bool:
        """
        Check if user has approver permission to the role

        Superusers, approvers and the role owner have invite permission.
        """
        if user.is_superuser or user.has_perm("kamu.approve_memberships"):
            return True
        groups = user.groups.all()
        try:
            Role.objects.filter(Q(approvers__in=groups) | Q(owner=user)).distinct().get(pk=self.pk)
            return True
        except Role.DoesNotExist:
            pass
        return False

    def is_inviter(self, user: UserType) -> bool:
        """
        Check if user has invite permission to the role

        Superusers, inviters, approvers and the role owner have invite permission.
        """
        if user.is_superuser or user.has_perm("kamu.approve_memberships") or user.has_perm("kamu.invite_memberships"):
            return True
        groups = user.groups.all()
        try:
            Role.objects.filter(Q(inviters__in=groups) | Q(approvers__in=groups) | Q(owner=user)).distinct().get(
                pk=self.pk
            )
            return True
        except Role.DoesNotExist:
            pass
        return False


class Permission(models.Model):
    """
    Stores a permission.
    """

    identifier = models.CharField(max_length=50, unique=True, verbose_name=_("Permission identifier"))

    class Type(models.TextChoices):
        ACCOUNT = ("account", _("User account"))
        GENERIC = ("generic", _("Generic permission"))
        SERVICE = ("service", _("Service"))

    type = models.CharField(
        max_length=10, choices=Type.choices, default=Type.GENERIC, verbose_name=_("Permission type")
    )

    name_fi = models.CharField(max_length=200, verbose_name=_("Permission name (fi)"))
    name_en = models.CharField(max_length=200, verbose_name=_("Permission name (en)"))
    name_sv = models.CharField(max_length=200, verbose_name=_("Permission name (sv)"))
    description_fi = models.TextField(verbose_name=_("Permission description (fi)"))
    description_en = models.TextField(verbose_name=_("Permission description (en)"))
    description_sv = models.TextField(verbose_name=_("Permission description (sv)"))

    cost = models.IntegerField(verbose_name=_("Permission cost"))
    value = models.CharField(max_length=4000, blank=True, verbose_name=_("Permission value"))

    requirements = models.ManyToManyField(
        "kamu.Requirement", related_name="permission_requirements", verbose_name=_("Requirements"), blank=True
    )

    created_at = models.DateTimeField(default=timezone.now, verbose_name=_("Created at"))
    updated_at = models.DateTimeField(auto_now=True, verbose_name=_("Updated at"))

    class Meta:
        ordering = ["identifier"]
        verbose_name = _("Permission")
        verbose_name_plural = _("Permissions")

    def __str__(self) -> str:
        return self.name()

    def name(self, lang: str | None = None) -> str:
        """
        Returns Permission name in a given language (defaulting current language, or English).
        """
        if not lang:
            lang = get_language()
        if lang == "fi":
            return self.name_fi
        elif lang == "sv":
            return self.name_sv
        else:
            return self.name_en

    def description(self, lang: str | None = None) -> str:
        """
        Returns Permission description in a given language (defaulting current language, or English).
        """
        if not lang:
            lang = get_language()
        if lang == "fi":
            return self.description_fi
        elif lang == "sv":
            return self.description_sv
        else:
            return self.description_en

    @staticmethod
    def get_ordering_by_name() -> list[str]:
        """
        Order by name in current language.
        """
        lang = get_language()
        if lang == "fi":
            return ["name_fi"]
        elif lang == "sv":
            return ["name_sv"]
        else:
            return ["name_en"]

    def log_values(self) -> dict[str, str | int]:
        """
        Return values for audit log.
        """
        return {
            "permission_id": self.pk,
            "permission": self.identifier,
        }


class CustomAttributeRequirement(Enum, metaclass=EnumMeta):
    """
    Custom attribute requirements for membership.

    New custom attribute requirements must be defined here and the requirement test must be implemented in the
    Requirement.test() method.
    """

    EMAIL_ADDRESS = (
        "email_address",
        _("The membership requires a verified email address."),
        "contact-change",
        _("Add and verify email address"),
    )
    EXTERNAL_EMAIL_ADDRESS = (
        "external_email_address",
        _("The membership requires a verified external email address."),
        "contact-change",
        _("Add and verify external email address"),
    )
    PHONE_NUMBER = (
        "phone_number",
        _("The membership requires a verified phone number."),
        "contact-change",
        _("Add and verify phone number"),
    )
    ATTRIBUTES_FOR_VERIFICATION = (
        "attributes_for_verification",
        _(
            "The membership requires either Finnish personal identity code for Suomi.fi e-Identification, "
            "or date of birth and official names for identification with either an eIDAS-compatible e-ID "
            "or an official identity document."
        ),
        "identity-change",
        _("Add attributes for identity verification"),
    )

    def __new__(cls, *args: StrOrPromise, **kwds: StrOrPromise) -> CustomAttributeRequirement:
        obj = object.__new__(cls)
        obj._value_ = args[0]
        return obj

    def __init__(self, attribute: str, help_text: StrOrPromise, link_target: str, link_text: StrOrPromise):
        self.attribute: str = attribute
        self.help_text: StrOrPromise = help_text
        self.link_target: str = link_target
        self.link_text: StrOrPromise = link_text

    @classmethod
    def attributes(cls) -> list[str]:
        return [member.attribute for member in cls]


class Requirement(models.Model):
    """
    Stores a requirement.
    """

    name_fi = models.CharField(max_length=200, verbose_name=_("Requirement name (fi)"))
    name_en = models.CharField(max_length=200, verbose_name=_("Requirement name (en)"))
    name_sv = models.CharField(max_length=200, verbose_name=_("Requirement name (sv)"))

    class Type(models.TextChoices):
        CONTRACT = ("contract", _("Requires a signed contract of type (value)"))
        ATTRIBUTE = ("attribute", _("User attribute (value) is defined"))
        ASSURANCE = ("assurance", _("Assurance level at least level"))
        EXTERNAL = ("external", _("External requirement"))

    type = models.CharField(max_length=20, choices=Type.choices, verbose_name=_("Requirement type"))
    value = models.CharField(
        blank=True,
        max_length=255,
        verbose_name=_("Requirement value"),
    )
    level = models.IntegerField(
        default=0,
        verbose_name=_("Level or version required"),
        help_text=_(
            "Require a minimum level of assurance or attribute verification level, or a minimum version of "
            "contract. Contract level must be a positive integer. Assurance levels are from 10 (low) to 40 (highest) "
            "and attribute verification levels are from 10 (self assured) to 50 (strong electrical verification)"
        ),
    )
    grace = models.IntegerField(
        default=0,
        verbose_name=_("Grace period (days)"),
        help_text=_("Grace period (days) before membership status is changed."),
    )

    created_at = models.DateTimeField(default=timezone.now, verbose_name=_("Created at"))
    updated_at = models.DateTimeField(auto_now=True, verbose_name=_("Updated at"))

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["type", "value", "grace"], name="unique_requirement"),
        ]
        ordering = ["type"]
        verbose_name = _("Requirement")
        verbose_name_plural = _("Requirements")

    def __str__(self) -> str:
        return self.name()

    def name(self, lang: str | None = None) -> str:
        """
        Returns requirement name in a given language (defaulting current language, or English).
        """
        if not lang:
            lang = get_language()
        if lang == "fi":
            return self.name_fi
        elif lang == "sv":
            return self.name_sv
        else:
            return self.name_en

    @staticmethod
    def get_ordering_by_name() -> list[str]:
        """
        Order by name in current language.
        """
        lang = get_language()
        if lang == "fi":
            return ["name_fi"]
        elif lang == "sv":
            return ["name_sv"]
        else:
            return ["name_en"]

    def log_values(self) -> dict[str, str | int]:
        """
        Return values for audit log.
        """
        return {
            "requirement_id": self.pk,
            "requirement_type": self.type,
        }

    def clean(self) -> None:
        """
        Validates requirement data.
        """
        from kamu.models.identity import Identity

        if self.type == Requirement.Type.CONTRACT:
            if not self.value:
                raise ValidationError({"value": [_("Contract requirement needs contract type as a value.")]})
            if self.level and self.level < 0:
                raise ValidationError({"level": [_("Contract version must be a positive integer.")]})
        if self.type == Requirement.Type.ASSURANCE:
            min_assurance = Identity.AssuranceLevel.LOW
            max_assurance = Identity.AssuranceLevel.HIGHEST
            level = int(self.level)
            if level not in Identity.AssuranceLevel.values or not min_assurance <= level <= max_assurance:
                assurance_levels = ", ".join(
                    f"{assurance.value} ({assurance.label.lower()})"
                    for assurance in Identity.AssuranceLevel
                    if min_assurance <= assurance <= max_assurance
                )
                raise ValidationError(
                    {"level": [_("Allowed assurance levels are: %(choices)s.") % {"choices": assurance_levels}]}
                )
        if self.type == Requirement.Type.ATTRIBUTE:
            if self.value not in CustomAttributeRequirement.attributes():
                try:
                    Identity._meta.get_field(self.value)
                except FieldDoesNotExist:
                    raise ValidationError({"value": [_("Invalid attribute name.")]})
            if self.level:
                try:
                    Identity._meta.get_field(self.value + "_verification")
                except FieldDoesNotExist:
                    raise ValidationError({"level": [_("Attribute does not have verification level.")]})
                min_verification = Identity.VerificationMethod.SELF_ASSURED
                max_verification = Identity.VerificationMethod.STRONG
                level = int(self.level)
                if (
                    level not in Identity.VerificationMethod.values
                    or not min_verification <= level <= max_verification
                ):
                    verification_levels = ", ".join(
                        f"{verification.value} ({verification.label.lower()})"
                        for verification in Identity.VerificationMethod
                        if min_verification <= verification <= max_verification
                    )
                    raise ValidationError(
                        {"level": [_("Allowed levels are: %(choices)s.") % {"choices": verification_levels}]}
                    )

    def test(self, identity: IdentityType | None) -> bool:
        """
        Test if the requirement is met by the identity.

        Fail if the identity is None, or if the requirement type is not recognised.
        """

        from kamu.models.identity import Identity

        if not identity:
            return False
        if self.type == Requirement.Type.CONTRACT:
            return identity.has_contract(self.value, self.level)
        if self.type == Requirement.Type.ATTRIBUTE:
            if self.value == CustomAttributeRequirement.PHONE_NUMBER.attribute:
                return identity.has_phone_number()
            if self.value == CustomAttributeRequirement.EMAIL_ADDRESS.attribute:
                return identity.has_email_address()
            if self.value == CustomAttributeRequirement.EXTERNAL_EMAIL_ADDRESS.attribute:
                return identity.has_email_address(external=True)
            if self.value == CustomAttributeRequirement.ATTRIBUTES_FOR_VERIFICATION.attribute:
                return identity.has_attributes_for_verification(self.level)
            return identity.has_attribute(self.value, self.level)
        if self.type == Requirement.Type.ASSURANCE:
            return identity.has_assurance(Identity.AssuranceLevel(self.level))
        return False
