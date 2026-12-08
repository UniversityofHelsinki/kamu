"""
Role views for the UI.
"""

from typing import Any

from django.conf import settings
from django.contrib.auth.mixins import LoginRequiredMixin
from django.contrib.auth.models import Group
from django.core.exceptions import PermissionDenied
from django.db.models import Q, QuerySet
from django.http import HttpRequest, HttpResponseBase
from django.utils import timezone
from django.utils.translation import get_language
from django.views.generic import DetailView, ListView

from kamu.connectors.ldap import LDAP_SIZELIMIT_EXCEEDED, ldap_get_group_members
from kamu.forms.role import RoleSearchForm
from kamu.models.membership import Membership
from kamu.models.role import Permission, Role
from kamu.utils.audit import AuditLog
from kamu.utils.membership import get_mass_invite_limit

audit_log = AuditLog()


class RoleDetailView(LoginRequiredMixin, DetailView[Role]):
    """
    View for role details.
    """

    model = Role
    template_name = "role/role_detail.html"

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """
        Add memberships to context, if user is owner, approver or inviter.
        """
        context = super().get_context_data(**kwargs)
        user = self.request.user
        if not user.is_authenticated:
            raise PermissionDenied
        if self.request.user.has_perm("kamu.search_roles") and getattr(
            settings, "LDAP_SHOW_GROUP_MEMBER_LISTS", False
        ):
            context["group_members"] = True
        else:
            context["group_members"] = False
        if self.object.is_inviter(user):
            context["mass_invite_limit"] = get_mass_invite_limit(user)
            context["memberships"] = Membership.objects.filter(
                role=self.object, expire_date__gte=timezone.now().date()
            ).prefetch_related("identity")
            audit_log.info(
                "List role memberships",
                category="role",
                action="read",
                outcome="success",
                request=self.request,
                objects=[self.object],
            )
            context["is_inviter"] = True
        if self.object.is_approver(user):
            context["is_approver"] = True
        context["ad_account_types"] = getattr(settings, "AD_ACCOUNT_TYPES", [])
        context["admin_account_types"] = getattr(settings, "ADMIN_ACCOUNT_TYPES", [])
        return context


class RoleDetailGroupView(LoginRequiredMixin, DetailView[Role]):
    """
    View for role details.
    """

    model = Role
    template_name = "role/role_detail_group.html"

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """
        Add group and group members to context, if user has search_roles permission.
        """
        context = super().get_context_data(**kwargs)
        user = self.request.user
        if not (
            user.is_authenticated
            and user.has_perm("kamu.search_roles")
            and getattr(settings, "LDAP_SHOW_GROUP_MEMBER_LISTS", False)
        ):
            raise PermissionDenied
        try:
            group = Group.objects.get(pk=self.kwargs.get("group_pk"))
        except Group.DoesNotExist:
            group = None
        if not group:
            raise PermissionDenied
        if self.object.approvers.filter(pk=group.pk).exists():
            context["group_type"] = "approver"
        elif self.object.inviters.filter(pk=group.pk).exists():
            context["group_type"] = "inviter"
        else:
            raise PermissionDenied
        try:
            members = ldap_get_group_members(group.name)
        except LDAP_SIZELIMIT_EXCEEDED:
            members = None
            context["group_members_too_many"] = True
        context["group"] = group
        context["group_members"] = sorted(members) if members else []
        return context


class RoleFilterMixin:

    def filter_by_permission(self, queryset: QuerySet[Role], permission: Permission) -> QuerySet[Role]:
        """
        Filter role queryset by a specific permission.

        Get all roles the with hierarchical permission and filter the queryset with those.
        """
        roles_with_permission_ids = set(Role.objects.filter(permissions=permission).values_list("pk", flat=True))
        current_level_ids = roles_with_permission_ids.copy()
        depth = 1
        while current_level_ids and depth < settings.ROLE_HIERARCHY_MAXIMUM_DEPTH:
            current_level_ids = (
                set(Role.objects.filter(parent_id__in=current_level_ids).values_list("pk", flat=True))
                - roles_with_permission_ids
            )
            roles_with_permission_ids.update(current_level_ids)
            depth += 1
        return queryset.filter(pk__in=roles_with_permission_ids)

    def search_queryset(self, queryset: QuerySet[Role], search: str) -> QuerySet[Role]:
        """
        Search role queryset based on the current language.
        """
        if get_language() == "fi":
            queryset = queryset.filter(
                Q(identifier__icontains=search) | Q(name_fi__icontains=search) | Q(description_fi__icontains=search)
            )
        elif get_language() == "sv":
            queryset = queryset.filter(
                Q(identifier__icontains=search) | Q(name_sv__icontains=search) | Q(description_sv__icontains=search)
            )
        else:
            queryset = queryset.filter(
                Q(identifier__icontains=search) | Q(name_en__icontains=search) | Q(description_en__icontains=search)
            )
        return queryset

    def apply_get_filters(self, request: HttpRequest, queryset: QuerySet[Role]) -> QuerySet[Role]:
        search = request.GET.get("search", None)
        permission = request.GET.get("permission", None)
        if search:
            queryset = self.search_queryset(queryset, search)
        if permission:
            queryset = self.filter_by_permission(queryset, Permission.objects.get(pk=permission))
        return queryset


class RoleListMixin(LoginRequiredMixin, RoleFilterMixin, ListView[Role]):
    """
    Mixin for role list views.
    """

    model = Role

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """
        Add search form to ListView, including search parameters if present.
        """
        context = super().get_context_data(**kwargs)
        if "search" in self.request.GET or "permission" in self.request.GET:
            context["form"] = RoleSearchForm(self.request.GET)
            context["show_filter_limit"] = 0
        else:
            context["form"] = RoleSearchForm()
            context["show_filter_limit"] = getattr(settings, "ROLE_LIST_FILTER_LIMIT", 5)
        return context


class RoleListApproverView(RoleListMixin):
    """
    List all roles where user is an approver.
    """

    template_name = "role/role_list_approver.html"

    def get_queryset(self) -> QuerySet[Role]:
        """
        Filter queryset to approvers and owners.
        """
        user = self.request.user
        if not user.is_authenticated:
            raise PermissionDenied
        groups = user.groups.all()
        queryset = (
            Role.objects.filter(Q(approvers__in=groups) | Q(owner=user))
            .distinct()
            .order_by(*Role.get_ordering_by_name())
        )
        queryset = self.apply_get_filters(self.request, queryset)
        return queryset.prefetch_related("owner", "parent")


class RoleListInviterView(RoleListMixin):
    """
    List all roles where user is an inviter.
    """

    template_name = "role/role_list_inviter.html"

    def get_queryset(self) -> QuerySet[Role]:
        """
        Filter queryset to inviters, approvers and owners.
        """
        user = self.request.user
        if not user.is_authenticated:
            raise PermissionDenied
        groups = user.groups.all()
        queryset = (
            Role.objects.filter(Q(approvers__in=groups) | Q(inviters__in=groups) | Q(owner=user))
            .distinct()
            .order_by(*Role.get_ordering_by_name())
        )
        queryset = self.apply_get_filters(self.request, queryset)
        return queryset.prefetch_related("owner", "parent")


class RoleListOwnerView(RoleListMixin):
    """
    List all roles owned by the user.
    """

    template_name = "role/role_list_owner.html"

    def get_queryset(self) -> QuerySet[Role]:
        """
        Filter queryset to owners.
        """
        user = self.request.user
        if not user.is_authenticated:
            raise PermissionDenied
        queryset = Role.objects.filter(owner=user).order_by(*Role.get_ordering_by_name())
        return queryset.prefetch_related("owner", "parent")


class RoleSearchView(LoginRequiredMixin, RoleFilterMixin, ListView[Role]):
    """
    View for role search.
    """

    model = Role
    template_name = "role/role_search.html"

    def dispatch(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponseBase:
        if not self.request.user.has_perm("kamu.search_roles"):
            raise PermissionDenied
        return super().dispatch(request, *args, **kwargs)

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """
        Add search form to ListView, including search parameters if present.
        """
        context = super().get_context_data(**kwargs)
        if "search" in self.request.GET or "permission" in self.request.GET:
            context["form"] = RoleSearchForm(self.request.GET)
            context["show_results"] = True
        else:
            context["form"] = RoleSearchForm()
            context["show_results"] = False
        return context

    def get_queryset(self) -> QuerySet[Role]:
        """
        Filter queryset based on search parameters.
        """
        queryset = Role.objects.all()
        queryset = self.apply_get_filters(self.request, queryset)
        return queryset.prefetch_related("owner", "parent").order_by(*Role.get_ordering_by_name())
