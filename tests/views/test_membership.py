"""
View tests for memberships and invites.
"""

import datetime
from unittest import mock
from unittest.mock import ANY, call, patch

from django.conf import settings
from django.contrib.auth.models import Group, Permission
from django.contrib.contenttypes.models import ContentType
from django.core import mail
from django.test import Client, override_settings
from django.utils import timezone

from kamu.models.identity import EmailAddress, Identifier, Identity, PhoneNumber
from kamu.models.membership import Membership
from kamu.models.role import Permission as KamuPermission
from kamu.models.token import Token
from kamu.utils.auth import set_default_permissions
from tests.data import PERSONS
from tests.setup import BaseTestCase
from tests.utils import MockLdapConn


class MembershipPermissionViewTests(BaseTestCase):
    def setUp(self):
        super().setUp()
        self.role = self.create_role()
        self.create_identity(user=True)
        self.create_superidentity(user=True)
        self.membership = self.create_membership(
            self.role,
            None,
            start_delta_days=0,
            expire_delta_days=1,
            inviter=self.superuser,
            invite_email_address="invited_user@example.org",
        )
        self.url = f"/membership/{self.membership.pk}/"
        self.client = Client()
        self.client.force_login(self.user)

    def test_view_membership_without_permissions(self):
        response = self.client.get(f"/membership/{self.membership.pk}/")
        self.assertEqual(response.status_code, 404)

    def test_view_membership_with_generic_view_permission(self):
        content_type = ContentType.objects.get(app_label="kamu", model="membership")
        permission, _ = Permission.objects.get_or_create(
            content_type=content_type,
            codename="view_memberships",
        )
        self.user.user_permissions.add(permission)
        response = self.client.get(f"/membership/{self.membership.pk}/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(self.role.name(), response.content.decode("utf-8"))
        self.assertNotIn("Resend email invitation", response.content.decode("utf-8"))

    def test_view_membership_with_generic_inviter_permission(self):
        content_type = ContentType.objects.get(app_label="kamu", model="membership")
        permission, _ = Permission.objects.get_or_create(
            content_type=content_type,
            codename="invite_memberships",
        )
        self.user.user_permissions.add(permission)
        self.client.force_login(self.user)
        response = self.client.get(f"/membership/{self.membership.pk}/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(self.role.name(), response.content.decode("utf-8"))
        self.assertIn("Resend email invitation", response.content.decode("utf-8"))
        self.assertNotIn("End membership", response.content.decode("utf-8"))

    def test_view_membership_with_generic_approver_permission(self):
        content_type = ContentType.objects.get(app_label="kamu", model="membership")
        permission, _ = Permission.objects.get_or_create(
            content_type=content_type,
            codename="approve_memberships",
        )
        self.user.user_permissions.add(permission)
        self.client.force_login(self.user)
        response = self.client.get(f"/membership/{self.membership.pk}/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(self.role.name(), response.content.decode("utf-8"))
        self.assertIn("End membership", response.content.decode("utf-8"))


class MembershipViewTests(BaseTestCase):
    def setUp(self):
        super().setUp()
        self.create_identity(user=True)
        self.create_superidentity(user=True)
        self.role = self.create_role()
        self.membership = self.create_membership(
            self.role,
            self.identity,
            start_delta_days=0,
            expire_delta_days=1,
            inviter=self.superuser,
            invite_email_address="invited_user@example.org",
            invite_given_name="Invited",
            invite_surname="User",
        )
        self.url = f"/membership/{self.membership.pk}/"
        self.group = Group.objects.create(name="group")
        self.role.inviters.add(self.group)
        self.user.groups.add(self.group)
        self.client = Client()
        self.client.force_login(self.user)

    def test_show_membership_in_identity_details(self):
        response = self.client.get(f"/identity/{self.identity.pk}/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("Current and upcoming memberships", response.content.decode("utf-8"))
        self.assertIn(self.role.name(), response.content.decode("utf-8"))
        self.assertIn(self.identity.display_name(), response.content.decode("utf-8"))
        self.assertNotIn("invited_user@example.org", response.content.decode("utf-8"))
        self.assertNotIn("Approval required", response.content.decode("utf-8"))

    def test_show_membership_details(self):
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Membership details", response.content.decode("utf-8"))
        self.assertIn(self.role.name(), response.content.decode("utf-8"))
        self.assertIn(self.identity.display_name(), response.content.decode("utf-8"))
        self.assertNotIn("invited_user@example.org", response.content.decode("utf-8"))
        self.assertNotIn("Approval required", response.content.decode("utf-8"))

    def test_show_membership_without_linked_identity(self):
        self.membership.identity = None
        self.membership.save()
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Membership details", response.content.decode("utf-8"))
        self.assertIn("Invited User", response.content.decode("utf-8"))
        self.assertIn("invited_user@example.org", response.content.decode("utf-8"))
        self.assertIn("Resend email invitation", response.content.decode("utf-8"))

    def test_resend_membership_invite(self):
        self.membership.identity = None
        self.membership.save()
        response = self.client.post(self.url, {"resend_invite": "resend"}, follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("The email invitation has been sent.", response.content.decode("utf-8"))
        self.assertIn("Your personal invitation code is", mail.outbox[0].body)
        response = self.client.post(self.url, {"resend_invite": "resend"}, follow=True)
        self.assertIn("You tried to send a new email invitation too soon", response.content.decode("utf-8"))

    def test_resend_membership_invite_custom(self):
        self.membership.identity = None
        self.membership.invite_text = "Custom invite text"
        self.membership.invite_language = "en"
        self.membership.save()
        response = self.client.post(self.url, {"resend_invite": "resend"}, follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Your personal invitation code is", mail.outbox[0].body)
        self.assertIn("Custom invite text", mail.outbox[0].body)

    def test_show_expired_membership(self):
        self.role.approvers.add(self.group)
        self.membership.start_date = timezone.now().date() - datetime.timedelta(days=10)
        self.membership.expire_date = timezone.now().date() - datetime.timedelta(days=1)
        self.membership.save()
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Expired", response.content.decode("utf-8"))
        self.assertNotIn("Continue and edit membership", response.content.decode("utf-8"))

    def test_show_membership_approver_actions(self):
        self.role.approvers.add(self.group)
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Approve", response.content.decode("utf-8"))
        self.assertIn("Continue and edit membership", response.content.decode("utf-8"))
        self.assertIn("Reject membership", response.content.decode("utf-8"))
        self.assertIn("End membership", response.content.decode("utf-8"))

    @patch("kamu.utils.audit.logger_audit")
    def test_approve_membership(self, mock_logger):
        self.role.approvers.add(self.group)
        EmailAddress.objects.create(
            identity=self.superidentity, address="inviter@example.org", verified=timezone.now()
        )
        response = self.client.post(self.url, {"approve_membership": "approve"}, follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("Approval required", response.content.decode("utf-8"))
        self.membership.refresh_from_db()
        self.assertEqual(self.membership.approver, self.user)
        mock_logger.log.assert_has_calls(
            [
                call(
                    20,
                    "Membership to External employee approved for member: Tester Mc.",
                    extra=ANY,
                ),
            ]
        )
        self.assertIn("invited_user@example.org", mail.outbox[0].to)
        self.assertIn("has been approved", mail.outbox[0].body)
        self.assertIn("inviter@example.org", mail.outbox[1].to)
        self.assertIn("has approved the invitation", mail.outbox[1].body)

    def test_disallow_approve_expired_membership(self):
        self.role.approvers.add(self.group)
        self.membership.start_date = timezone.now().date() - datetime.timedelta(days=10)
        self.membership.expire_date = timezone.now().date() - datetime.timedelta(days=1)
        self.membership.save()
        response = self.client.post(self.url, {"approve_membership": "approve"}, follow=True)
        self.assertEqual(response.status_code, 403)

    @patch("kamu.utils.audit.logger_audit")
    def test_approve_membership_without_identity(self, mock_logger):
        self.membership.identity = None
        self.membership.save()
        Token.objects.create_invite_token(self.membership)
        self.role.approvers.add(self.group)
        response = self.client.post(self.url, {"approve_membership": "approve"}, follow=True)
        self.assertEqual(response.status_code, 200)
        mock_logger.log.assert_has_calls(
            [
                call(
                    20,
                    "Membership to External employee approved for member: invited_user@example.org",
                    extra=ANY,
                ),
            ]
        )
        self.assertEqual(len(mail.outbox), 0)

    def test_approve_membership_without_identity_and_invite(self):
        self.membership.identity = None
        self.membership.save()
        self.role.approvers.add(self.group)
        response = self.client.post(self.url, {"approve_membership": "approve"}, follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(mail.outbox), 1)
        self.assertIn("Register as a member on Kamu using your personal link below", mail.outbox[0].body)

    def test_view_membership_approval_list(self):
        response = self.client.get("/membership/approval/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context_data["object_list"].count(), 0)
        response = self.client.get("/membership/approval/?include_inviters=1")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context_data["object_list"].count(), 1)
        self.membership.cancelled_at = timezone.now()
        self.membership.save()
        response = self.client.get("/membership/approval/?include_inviters=1")
        self.assertEqual(response.context_data["object_list"].count(), 0)
        self.membership.cancelled_at = None
        self.membership.approver = self.user
        self.membership.save()
        response = self.client.get("/membership/approval/?include_inviters=1")
        self.assertEqual(response.context_data["object_list"].count(), 0)

    def test_view_membership_expiring_list(self):
        response = self.client.get("/membership/expiring/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context_data["object_list"].count(), 0)
        response = self.client.get("/membership/expiring/?include_inviters=1")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context_data["object_list"].count(), 1)
        self.membership.cancelled_at = timezone.now()
        self.membership.save()
        response = self.client.get("/membership/expiring/?include_inviters=1")
        self.assertEqual(response.context_data["object_list"].count(), 0)
        self.membership.cancelled_at = None
        self.membership.expire_date = timezone.now().date() + datetime.timedelta(days=31)
        self.membership.save()
        response = self.client.get("/membership/expiring/?include_inviters=1")
        self.assertEqual(response.context_data["object_list"].count(), 0)

    def test_view_membership_managed_list(self):
        response = self.client.get("/membership/managed/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context_data["object_list"].count(), 0)
        self.membership.inviter = self.user
        self.membership.save()
        response = self.client.get("/membership/managed/")
        self.assertEqual(response.context_data["object_list"].count(), 1)
        response = self.client.get("/membership/managed/?limit=inviter")
        self.assertEqual(response.context_data["object_list"].count(), 1)
        response = self.client.get("/membership/managed/?limit=approver")
        self.assertEqual(response.context_data["object_list"].count(), 0)
        self.membership.approver = self.user
        self.membership.save()
        response = self.client.get("/membership/managed/?limit=approver")
        self.assertEqual(response.context_data["object_list"].count(), 1)
        response = self.client.get("/membership/managed/")
        self.assertEqual(response.context_data["object_list"].count(), 1)

    def test_edit_membership_without_access(self):
        url = f"{self.url}change/"
        response = self.client.post(
            url,
            {
                "start_date": timezone.now().date(),
                "expire_date": timezone.now().date() + datetime.timedelta(days=2),
                "reason": "Because new role",
            },
            follow=True,
        )
        self.assertEqual(response.status_code, 403)

    @patch("kamu.utils.audit.logger_audit")
    def test_edit_membership(self, mock_logger):
        self.role.approvers.add(self.group)
        url = f"{self.url}change/"
        expire_date = timezone.now().date() + datetime.timedelta(days=2)
        response = self.client.post(
            url,
            {
                "start_date": timezone.now().date(),
                "expire_date": expire_date,
                "reason": "Updated",
            },
            follow=True,
        )
        self.assertEqual(response.status_code, 200)
        self.membership.refresh_from_db()
        self.assertEqual(self.membership.reason, "Updated")
        self.assertEqual(self.membership.approver, self.user)
        self.assertEqual(self.membership.expire_date, expire_date)
        mock_logger.log.assert_has_calls(
            [
                call(
                    20,
                    f"Membership modified, role: {self.role.name()}, identity: {self.identity.display_name()}",
                    extra=ANY,
                ),
            ]
        )

    def test_disallow_edit_expired_membership(self):
        self.role.approvers.add(self.group)
        url = f"{self.url}change/"
        self.membership.start_date = timezone.now().date() - datetime.timedelta(days=10)
        self.membership.expire_date = timezone.now().date() - datetime.timedelta(days=1)
        self.membership.save()
        response = self.client.get(url)
        self.assertEqual(response.status_code, 403)

    def test_edit_membership_ignore_past_start_date_change(self):
        self.role.approvers.add(self.group)
        url = f"{self.url}change/"
        self.client.post(
            url,
            {
                "start_date": timezone.now().date() + datetime.timedelta(days=1),
                "expire_date": self.membership.expire_date,
                "reason": "Updated",
            },
            follow=True,
        )
        self.membership.refresh_from_db()
        self.assertEqual(self.membership.start_date, timezone.now().date())

    def test_edit_membership_update_verification_phone_number(self):
        self.membership.identity = None
        self.membership.save()
        self.role.approvers.add(self.group)
        self.membership.save()
        url = f"{self.url}change/"
        response = self.client.post(
            url,
            {
                "start_date": self.membership.start_date,
                "expire_date": self.membership.expire_date,
                "reason": "Updated",
                "verify_phone_number": "+123456789",
            },
            follow=True,
        )
        self.assertIn("An SMS confirmation will be sent to +123456789.", response.content.decode("utf-8"))

    @patch("kamu.utils.audit.logger_audit")
    def test_end_membership(self, mock_logger):
        response = self.client.post(self.url, {"end_membership": "end"}, follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Membership set to end today", response.content.decode("utf-8"))
        self.membership.refresh_from_db()
        self.assertEqual(self.membership.expire_date, timezone.now().date())
        mock_logger.log.assert_has_calls(
            [
                call(
                    20,
                    f"Membership to {self.role.name()} ended for identity: {self.identity.display_name()}",
                    extra=ANY,
                ),
            ]
        )

    def test_cancel_membership_without_approver_access(self):
        response = self.client.post(self.url, {"cancel_membership": "cancel"}, follow=True)
        self.assertEqual(response.status_code, 403)

    @patch("kamu.utils.audit.logger_audit")
    def test_reject_membership(self, mock_logger):
        self.role.approvers.add(self.group)
        EmailAddress.objects.create(
            identity=self.superidentity, address="inviter@example.org", verified=timezone.now()
        )
        response = self.client.post(self.url, {"cancel_membership": "cancel"}, follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Membership cancelled", response.content.decode("utf-8"))
        self.assertNotIn("Cancel membership", response.content.decode("utf-8"))
        self.membership.refresh_from_db()
        self.assertIsNotNone(self.membership.cancelled_at)
        mock_logger.log.assert_has_calls(
            [
                call(
                    20,
                    f"Membership to {self.role.name()} cancelled for identity: {self.identity.display_name()}",
                    extra=ANY,
                ),
            ]
        )
        self.assertIn("invited_user@example.org", mail.outbox[0].to)
        self.assertIn("Your role membership has been rejected", mail.outbox[0].subject)
        self.assertIn("inviter@example.org", mail.outbox[1].to)
        self.assertIn("The invitation you sent via Kamu has been declined", mail.outbox[1].subject)

    @patch("kamu.utils.audit.logger_audit")
    def test_cancel_membership(self, mock_logger):
        self.membership.approver = self.user
        self.membership.save()
        self.role.approvers.add(self.group)
        response = self.client.post(self.url, {"cancel_membership": "cancel"}, follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Your role membership has been cancelled", mail.outbox[0].subject)

    def test_end_membership_without_access(self):
        self.membership.identity = self.superidentity
        self.membership.save()
        response = self.client.post(self.url, {"end_membership": "end"}, follow=True)
        self.assertEqual(response.status_code, 403)


class MembershipJoinTests(BaseTestCase):
    def setUp(self):
        super().setUp()
        self.create_identity(user=True)
        self.role = self.create_role()
        self.url = "/role/"
        self.client = Client()
        self.client.force_login(self.user)

    def _test_join_role(self, start_date_delta: int = 0, expire_date_delta: int = 0):
        url = f"{self.url}{self.role.pk}/join/"
        return self.client.post(
            url,
            {
                "start_date": timezone.now().date() + datetime.timedelta(days=start_date_delta),
                "expire_date": timezone.now().date() + datetime.timedelta(days=expire_date_delta),
                "reason": "Because",
            },
            follow=True,
        )

    @mock.patch("kamu.utils.audit.logger_audit")
    def test_join_role(self, mock_logger):
        group = Group.objects.create(name="approver")
        self.user.groups.add(group)
        self.role.approvers.add(group)
        response = self._test_join_role(expire_date_delta=7)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Agreement on membership of the University community", response.content.decode("utf-8"))
        self.assertIn(self.identity.display_name(), response.content.decode("utf-8"))
        mock_logger.log.assert_has_calls(
            [
                call(
                    20,
                    f"Membership to {self.role.name()} added to identity: {self.identity.display_name()}",
                    extra=ANY,
                ),
                call(20, "Read membership information", extra=ANY),
            ]
        )

    def test_join_role_without_approver_status(self):
        response = self._test_join_role()
        self.assertEqual(response.status_code, 403)

    def test_join_role_with_invalid_date(self):
        response = self._test_join_role(start_date_delta=7)
        self.assertIn("Membership expiry date cannot be earlier than start date", response.content.decode("utf-8"))

    def test_join_role_with_too_long_duration(self):
        self.role.maximum_duration = 3
        self.role.save()
        response = self._test_join_role(expire_date_delta=4)
        self.assertIn("Maximum membership duration for this role is 3 days.", response.content.decode("utf-8"))


class MembershipInviteTests(BaseTestCase):
    def setUp(self):
        super().setUp()
        self.create_identity(user=True, email=True)
        self.role = self.create_role()
        self.url = "/role/1/invite/"
        self.client = Client()
        self.client.force_login(self.user)
        set_default_permissions(self.user)
        self.group = Group.objects.create(name="InviterGroup")
        self.role.inviters.add(self.group)
        self.user.groups.add(self.group)

    def test_invite_view_without_inviter_permission(self):
        self.user.groups.remove(self.group)
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 403)

    def test_invite_view(self):
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 200)

    @mock.patch("kamu.views.identity.ldap_search")
    def test_search_user(self, mock_ldap):
        mock_ldap.return_value = []
        data = {
            "given_names": "test",
        }
        response = self.client.post(self.url, data)
        self.assertEqual(response.status_code, 200)
        self.assertIn(self.identity.display_name(), response.content.decode("utf-8"))
        self.assertIn("Select", response.content.decode("utf-8"))

    @mock.patch("kamu.connectors.ldap.logger")
    def test_search_ldap_fail(self, mock_logger):
        data = {
            "identifier": "testuser",
        }
        response = self.client.post(self.url, data)
        self.assertEqual(response.status_code, 200)
        self.assertIn("LDAP search failed", response.content.decode("utf-8"))
        mock_logger.error.assert_called_once()

    @mock.patch("kamu.connectors.ldap._get_connection")
    @override_settings(SKIP_NAME_SEARCH_IF_IDENTIFIER_MATCHES=False)
    def test_search_ldap(self, mock_ldap):
        mock_ldap.return_value = MockLdapConn(limited_fields=True)
        data = {
            "given_names": "test",
            "identifier": "testuser",
        }
        response = self.client.post(self.url, data)
        self.assertEqual(response.status_code, 200)
        self.assertIn(self.identity.display_name(), response.content.decode("utf-8"))
        self.assertEqual(response.content.decode("utf-8").count("ldap.user@example.org"), 1)

    @override_settings(ALLOW_TEST_FPIC=True)
    @mock.patch("kamu.connectors.ldap._get_connection")
    def test_search_ldap_fpic(self, mock_ldap):
        mock_ldap.return_value = MockLdapConn(limited_fields=True)
        data = {
            "identifier": "010181-900C",
        }
        response = self.client.post(self.url, data)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.content.decode("utf-8").count("ldap.user@example.org"), 1)

    @mock.patch("kamu.connectors.ldap._get_connection")
    def test_search_ldap_sizelimit_exceeded(self, mock_ldap):
        mock_ldap.return_value = MockLdapConn(limited_fields=True, size_exceeded=True)
        data = {
            "given_names": "test",
            "identifier": "testuser",
        }
        response = self.client.post(self.url, data)
        self.assertIn("search returned too many results", response.content.decode("utf-8"))

    @mock.patch("kamu.connectors.ldap._get_connection")
    def test_search_ldap_escaping(self, mock_ldap):
        conn = MockLdapConn(limited_fields=True)
        mock_ldap.return_value = conn
        data = {
            "given_names": "t*est",
        }
        response = self.client.post(self.url, data)
        self.assertEqual(response.status_code, 200)
        self.assertIn("(givenName=*t\\2aest*)", conn.search_args[0][2])

    @mock.patch("kamu.views.identity.ldap_search")
    def test_search_not_found_email(self, mock_ldap):
        mock_ldap.return_value = []
        data = {"identifier": "nonexisting@example.org"}
        response = self.client.post(self.url, data)
        self.assertEqual(response.status_code, 200)
        self.assertIn("The email address you provided was not found in our records", response.content.decode("utf-8"))

    @mock.patch("kamu.views.identity.ldap_search")
    def test_search_email_found_kamu(self, mock_ldap):
        mock_ldap.return_value = []
        data = {"identifier": self.email_address.address}
        response = self.client.post(self.url, data)
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(
            "The email address you provided was not found in our records", response.content.decode("utf-8")
        )

    @mock.patch("kamu.connectors.ldap._get_connection")
    def test_search_email_found_ldap(self, mock_ldap):
        mock_ldap.return_value = MockLdapConn()
        data = {"identifier": "ldap.user@example.org"}
        response = self.client.post(self.url, data)
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(
            "The email address you provided was not found in our records", response.content.decode("utf-8")
        )

    def test_join_role_with_identity(self):
        url = f"{self.url}{self.identity.pk}/"
        response = self.client.post(
            url,
            {
                "start_date": timezone.now().date(),
                "expire_date": timezone.now().date() + datetime.timedelta(days=7),
                "reason": "Because",
            },
            follow=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertTrue(Membership.objects.filter(role=self.role, identity=self.identity).exists())
        self.assertIn(f"{self.identity.display_name()} has invited you to join", mail.outbox[0].body)

    @mock.patch("kamu.connectors.ldap._get_connection")
    @mock.patch("kamu.utils.audit.logger_audit")
    @override_settings(ALLOW_TEST_FPIC=True)
    def test_add_role_with_ldap(self, mock_logger, mock_ldap):
        mock_ldap.return_value = MockLdapConn()
        url = f"{self.url}ldap/ldapuser/"
        response = self.client.post(
            url,
            {
                "start_date": timezone.now().date(),
                "expire_date": timezone.now().date() + datetime.timedelta(days=7),
                "reason": "Because",
                "notify_approvers": "on",
            },
            follow=True,
        )
        self.assertEqual(response.status_code, 200)
        identity = Identity.objects.get(uid="ldapuser")
        membership = Membership.objects.filter(role=self.role, identity=identity).first()
        self.assertIsNotNone(membership)
        self.assertEqual(identity.fpic, "010181-900C")
        self.assertEqual(identity.display_name(), "Ldap User")
        self.assertTrue(
            Identifier.objects.filter(
                identity=identity, type=Identifier.Type.EPPN, value=f"ldapuser{settings.LOCAL_EPPN_SUFFIX}"
            ).exists()
        )
        mock_logger.log.assert_has_calls(
            [
                call(20, "Identity created.", extra=ANY),
                call(20, "Email address added to identity Ldap User", extra=ANY),
                call(20, "Linked eppn identifier to identity Ldap User", extra=ANY),
                call(20, f"Membership to {self.role.name()} added to identity: Ldap User", extra=ANY),
            ]
        )
        self.assertIn(f"{self.identity.display_name()} has invited you to join", mail.outbox[0].body)
        self.assertIn(
            f"{membership.inviter.get_full_name()} has sent an invitation from Kamu for the role of {self.role}",
            mail.outbox[1].body,
        )
        self.assertIn(
            f"Person invited to the role: {membership.identity.display_name()}",
            mail.outbox[1].body,
        )

    @mock.patch("kamu.connectors.ldap._get_connection")
    @override_settings(ALLOW_TEST_FPIC=True)
    def test_join_role_with_ldap_existing_identity(self, mock_ldap):
        mock_ldap.return_value = MockLdapConn()
        Identifier.objects.create(identity=self.identity, type=Identifier.Type.FPIC, value="010181-900C")
        url = f"{self.url}ldap/ldapuser/"
        response = self.client.post(
            url,
            {
                "start_date": timezone.now().date(),
                "expire_date": timezone.now().date() + datetime.timedelta(days=7),
                "reason": "Because",
            },
            follow=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertTrue(Membership.objects.filter(role=self.role, identity=self.identity).exists())

    @override_settings(LDAP_SEARCH_FOR_INVITES=False)
    @override_settings(PERSONDB_SEARCH_FOR_INVITES=True)
    @mock.patch("kamu.connectors.persondb.PersonDBApiConnector.search_email")
    def test_search_email_found_persondb(self, mock_persondb):
        mock_persondb.return_value = [PERSONS.get("tester")]
        data = {"identifier": "tester@example.com"}
        response = self.client.post(self.url, data)
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("Email address not found", response.content.decode("utf-8"))
        self.assertIn("Test User", response.content.decode("utf-8"))

    @override_settings(LDAP_SEARCH_FOR_INVITES=False)
    @override_settings(PERSONDB_SEARCH_FOR_INVITES=True)
    @override_settings(PERSONDB_NAME_SEARCH_LIMIT=1)
    @mock.patch("kamu.connectors.persondb.PersonDBApiConnector.search_generic")
    def test_search_persondb_too_many_results(self, mock_persondb):
        mock_persondb.return_value = [PERSONS.get("tester"), PERSONS.get("tester")]
        data = {"given_names": "test"}
        response = self.client.post(self.url, data)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Name search returned too many results", response.content.decode("utf-8"))

    @override_settings(LDAP_SEARCH_FOR_INVITES=False)
    @override_settings(PERSONDB_SEARCH_FOR_INVITES=True)
    @mock.patch("kamu.connectors.persondb.PersonDBApiConnector.get_person")
    @mock.patch("kamu.utils.audit.logger_audit")
    @override_settings(ALLOW_TEST_FPIC=True)
    def test_add_role_with_persondb(self, mock_logger, mock_persondb):
        person = PERSONS.get("tester")
        mock_persondb.return_value = person
        url = f"{self.url}person/{person.person_uuid}/"
        response = self.client.post(
            url,
            {
                "start_date": timezone.now().date(),
                "expire_date": timezone.now().date() + datetime.timedelta(days=7),
                "reason": "Because",
            },
            follow=True,
        )
        self.assertEqual(response.status_code, 200)
        identity = Identity.objects.get(fpic="010181-900C")
        self.assertTrue(Membership.objects.filter(role=self.role, identity=identity).exists())
        self.assertEqual(identity.assurance_level, Identity.AssuranceLevel.HIGH)
        self.assertEqual(identity.display_name(), "Test User")
        self.assertEqual(identity.uid, "testuser")
        self.assertTrue(
            Identifier.objects.filter(
                identity=identity, type=Identifier.Type.PERSON, value=person.person_uuid
            ).exists()
        )
        self.assertFalse(identity.allow_auth_with_single_contact)
        self.assertFalse(identity.allow_auth_with_unverified_contact)
        for log_message in [
            "Identity created.",
            "Email address added to identity Test User",
            "Phone number added to identity Test User",
            "Linked person identifier to identity Test User",
            "Linked fpic identifier to identity Test User",
            f"Membership to {self.role.name()} added to identity: Test User",
            "tester@example.com",
            "tester@example.org",
            "+358401234567",
            "+358501234567",
        ]:
            self.assertTrue(
                any(log_message in str(call_args) for call_args in mock_logger.log.call_args_list),
                f"'{log_message}' not found in log calls: {mock_logger.log.call_args_list}",
            )
        self.assertEqual(len(mail.outbox), 1)

    @override_settings(LDAP_SEARCH_FOR_INVITES=False)
    @override_settings(PERSONDB_SEARCH_FOR_INVITES=True)
    @override_settings(PERSONDB_IMPORT_SET_AUTH_ATTRIBUTES=True)
    @mock.patch("kamu.connectors.persondb.PersonDBApiConnector.get_person")
    @mock.patch("kamu.utils.audit.logger_audit")
    def test_add_role_with_persondb_set_auth_attributes(self, mock_logger, mock_persondb):
        person = PERSONS.get("accountless")
        mock_persondb.return_value = person
        url = f"{self.url}person/{person.person_uuid}/"
        response = self.client.post(
            url,
            {
                "start_date": timezone.now().date(),
                "expire_date": timezone.now().date() + datetime.timedelta(days=7),
                "reason": "Because",
            },
            follow=True,
        )
        self.assertEqual(response.status_code, 200)
        identity = Identity.objects.get(given_names="Accountless")
        self.assertTrue(Membership.objects.filter(role=self.role, identity=identity).exists())
        self.assertEqual(identity.uid, None)
        self.assertTrue(identity.allow_auth_with_single_contact)
        self.assertTrue(identity.allow_auth_with_unverified_contact)
        for log_message in [
            "Identity created.",
            "Allowed authentication with single, unverified contact",
        ]:
            self.assertTrue(
                any(log_message in str(call_args) for call_args in mock_logger.log.call_args_list),
                f"'{log_message}' not found in log calls: {mock_logger.log.call_args_list}",
            )
        self.assertEqual(len(mail.outbox), 1)

    def test_email_invite_form_without_email(self):
        url = f"{self.url}email/"
        response = self.client.get(url)
        self.assertEqual(response.status_code, 403)

    def test_email_invite_form_inviter_permissions(self):
        url = f"{self.url}email/"
        self.session = self.client.session
        self.session["invitation_email_address"] = "invite@example.org"
        self.session.save()
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Reasons for membership", response.content.decode("utf-8"))
        self.assertIn("Notify approvers", response.content.decode("utf-8"))

    def test_email_invite_form_approver_permissions(self):
        url = f"{self.url}email/"
        self.role.approvers.add(self.group)
        self.session = self.client.session
        self.session["invitation_email_address"] = "invite@example.org"
        self.session.save()
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("Notify approvers", response.content.decode("utf-8"))

    def test_invite_account_alerts(self):
        url = f"{self.url}email/"
        self.session = self.client.session
        self.session["invitation_email_address"] = "invite@example.org"
        self.session.save()
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200)
        self.assertIn("No user account allowed", response.content.decode("utf-8"))
        self.role.permissions.create(
            type=KamuPermission.Type.ACCOUNT, identifier="lightaccount", value="lightaccount", cost=0
        )
        response = self.client.get(url)
        self.assertIn("Allows registration of limited user account", response.content.decode("utf-8"))
        self.role.permissions.create(type=KamuPermission.Type.ACCOUNT, identifier="account", value="account", cost=0)
        response = self.client.get(url)
        self.assertIn(
            "Allows registration of ordinary AD user account without A5e licence", response.content.decode("utf-8")
        )
        self.assertNotIn("No user account allowed", response.content.decode("utf-8"))
        self.role.permissions.create(type=KamuPermission.Type.GENERIC, identifier="licence:microsoft:a5e", cost=0)
        response = self.client.get(url)
        self.assertIn(
            "Allows registration of ordinary AD user account with A5e licence", response.content.decode("utf-8")
        )
        self.role.permissions.create(
            type=KamuPermission.Type.ACCOUNT, identifier="adminaccount", value="adminaccount", cost=0
        )
        response = self.client.get(url)
        self.assertIn("Allows registration of administration account", response.content.decode("utf-8"))
        self.assertIn("ordinary AD user account with A5e licence", response.content.decode("utf-8"))
        self.assertIn("limited user account", response.content.decode("utf-8"))
        self.assertNotIn("No user account allowed", response.content.decode("utf-8"))

    def _test_join_role_send_email_invite(
        self, preview=False, verify_phone_number="", send_invite_before_approval=True
    ):
        self.session = self.client.session
        self.session["invitation_email_address"] = "invite@example.org"
        self.session.save()
        url = f"{self.url}email/"
        data = {
            "start_date": timezone.now().date(),
            "expire_date": timezone.now().date() + datetime.timedelta(days=7),
            "reason": "Because",
            "invite_text": "Test text",
            "invite_email_address": "invite@example.org",
            "invite_given_name": "Invite",
            "invite_surname": "User",
            "invite_language": "en",
            "notify_approvers": "on",
            "send_invite_before_approval": "on" if send_invite_before_approval else "",
        }
        if verify_phone_number:
            data["verify_phone_number"] = verify_phone_number

        if preview:
            data["preview_message"] = ""
        return self.client.post(
            url,
            data,
            follow=True,
        )

    @mock.patch("kamu.utils.audit.logger_audit")
    def test_join_role_send_email_invite_preview(self, mock_logger):
        response = self._test_join_role_send_email_invite(preview=True)
        self.assertEqual(response.status_code, 200)
        self.assertFalse(
            Membership.objects.filter(
                role=self.role, identity=None, invite_email_address="invite@example.org"
            ).exists()
        )
        self.assertEqual(len(mail.outbox), 0)
        self.assertFalse(mock_logger.called)
        self.assertIn("Preview message", response.content.decode("utf-8"))

    @mock.patch("kamu.utils.audit.logger_audit")
    def test_join_role_send_email_invite(self, mock_logger):
        response = self._test_join_role_send_email_invite()
        self.assertEqual(response.status_code, 200)
        membership = Membership.objects.get(role=self.role, identity=None, invite_email_address="invite@example.org")
        self.assertEqual(membership.inviter, self.user)
        self.assertEqual(membership.invite_given_name, "Invite")
        self.assertEqual(membership.invite_surname, "User")
        self.assertIsNone(membership.approver)
        self.assertIn("Your personal invitation code is", mail.outbox[0].body)
        self.assertIn("Test text", mail.outbox[0].body)
        self.assertIn("Person invited to the role: invite@example.org", mail.outbox[1].body)
        mock_logger.log.assert_has_calls(
            [
                call(20, f"Invited invite@example.org to role {self.role.name()}", extra=ANY),
            ]
        )

    def test_join_role_no_email_before_approval(self):
        response = self._test_join_role_send_email_invite(send_invite_before_approval=False)
        self.assertEqual(response.status_code, 200)
        membership = Membership.objects.get(role=self.role, identity=None, invite_email_address="invite@example.org")
        self.assertEqual(membership.inviter, self.user)
        self.assertIsNone(membership.approver)
        self.assertEqual(len(mail.outbox), 1)
        self.assertNotIn("Your personal invitation code is", mail.outbox[0].body)

    def test_join_role_invite_as_approver(self):
        self.role.approvers.add(self.group)
        self._test_join_role_send_email_invite()
        membership = Membership.objects.get(role=self.role, identity=None, invite_email_address="invite@example.org")
        self.assertEqual(membership.inviter, self.user)
        self.assertEqual(membership.approver, self.user)

    def test_join_role_invite_require_phone_missing(self):
        self.role.require_sms_verification = True
        self.role.save()
        response = self._test_join_role_send_email_invite()
        self.assertIn("error_1_id_verify_phone_number", response.content.decode("utf-8"))

    def test_join_role_invite_require_phone(self):
        self.role.require_sms_verification = True
        self.role.save()
        response = self._test_join_role_send_email_invite(verify_phone_number="+1234567890")
        self.assertIn("An SMS confirmation will be sent to +1234567890.", response.content.decode("utf-8"))
        Membership.objects.get(
            role=self.role, identity=None, invite_email_address="invite@example.org", verify_phone_number="+1234567890"
        )

    def test_invite_form_help_text(self):
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 200)
        self.assertIn(
            "Start by searching for a person using their identifiers or name.",
            response.content.decode("utf-8"),
        )


class MembershipMassInviteViewTests(BaseTestCase):
    def setUp(self):
        super().setUp()
        self.create_identity(user=True, email=True)
        self.create_superidentity(user=True, phone=True)
        self.role = self.create_role()
        self.url = f"/role/{self.role.pk}/invite/multiple/"
        self.group = Group.objects.create(name="group")
        self.role.inviters.add(self.group)
        self.user.groups.add(self.group)
        self.data = {
            "start_date": timezone.now().date(),
            "expire_date": timezone.now().date() + datetime.timedelta(days=7),
            "reason": "Because",
            "invite_language": "en",
            "notify_approvers": "on",
            "send_invite_before_approval": "on",
        }
        self.client = Client()
        self.client.force_login(self.user)

    @override_settings(ALLOW_TEST_FPIC=True)
    @override_settings(MASS_INVITE_PERMISSION_GROUPS={"group": 3})
    def test_mass_invite_preview(self):
        identifier = Identifier.objects.create(
            identity=self.superidentity, type=Identifier.Type.FPIC, value="010181-900C"
        )
        response = self.client.post(
            self.url,
            self.data
            | {
                "invited": f"Test,User,{self.email_address}\nT,U,010181-900C\n,,invited@example.org",
                "preview_message": "True",
            },
        )
        self.assertIn("Multiple invites", response.content.decode("utf-8"))
        self.assertIn("Tester Mc.", response.content.decode("utf-8"))
        self.assertIn("Dr. User", response.content.decode("utf-8"))
        self.assertIn("invited@example.org", response.content.decode("utf-8"))
        identifier.deactivated_at = timezone.now()
        identifier.save()
        response = self.client.post(
            self.url,
            self.data
            | {"invited": f"{self.email_address}\n010181-900C\ninvited@example.org", "preview_message": "True"},
        )
        self.assertNotIn("Dr. User", response.content.decode("utf-8"))

    @override_settings(ALLOW_TEST_FPIC=True)
    @override_settings(MASS_INVITE_PERMISSION_GROUPS={"group": 3})
    def test_mass_invite_preview_with_sms_verification(self):
        self.role.require_sms_verification = True
        self.role.save()
        response = self.client.post(
            self.url,
            self.data
            | {
                "invited": "Test,User,missing@example.org\nT,U,invited@example.org,+1234567890",
                "preview_message": "True",
            },
        )
        self.assertIn(
            "Phone number is required for this role. Invalid line: &quot;Test,User,missing@example.org&quot;.",
            response.content.decode("utf-8"),
        )

    @override_settings(ALLOW_TEST_FPIC=True)
    @override_settings(MASS_INVITE_PERMISSION_GROUPS={"group": 3})
    @mock.patch("kamu.utils.audit.logger_audit")
    def test_mass_invite(self, mock_logger):
        Identifier.objects.create(identity=self.superidentity, type=Identifier.Type.FPIC, value="010181-900C")
        response = self.client.post(
            self.url,
            self.data | {"invited": f"Test,User,{self.email_address}\nT,U,010181-900C\n,,invited@example.org"},
            follow=True,
        )
        self.assertIn("Role details", response.content.decode("utf-8"))
        self.assertIn("Added following identities: Tester Mc., Dr. User", response.content.decode("utf-8"))
        self.assertIn(
            "The email invitation has been sent to following addresses: invited@example.org",
            response.content.decode("utf-8"),
        )
        mock_logger.log.assert_has_calls(
            [
                call(
                    20, f"Membership to {self.role.name()} added to identity: {self.user.get_full_name()}", extra=ANY
                ),
                call(
                    20,
                    f"Membership to {self.role.name()} added to identity: {self.superuser.get_full_name()}",
                    extra=ANY,
                ),
                call(20, f"Invited invited@example.org to role {self.role.name()}", extra=ANY),
                call(20, "List role memberships", extra=ANY),
            ]
        )
        self.assertIn("Tester Mc. has invited you to join", mail.outbox[0].body)
        self.assertIn("Tester Mc. has invited you to join the University of Helsinki in the role", mail.outbox[1].body)
        self.assertIn("invited to the role: 3 new members", mail.outbox[2].body)

    @override_settings(MASS_INVITE_PERMISSION_GROUPS={"group": 1})
    def test_mass_invite_too_many_lines(self):
        response = self.client.post(
            self.url,
            self.data
            | {"invited": f"Test,User,{self.email_address}\nT,U,{self.phone_number}", "preview_message": "True"},
        )
        self.assertIn("Too many invited persons.", response.content.decode("utf-8"))
        self.assertEqual(response.status_code, 200)

    @override_settings(MASS_INVITE_PERMISSION_GROUPS={"group": 3})
    def test_mass_invite_attribute_conflict(self):
        self.phone_number.verified = timezone.now()
        self.phone_number.save()
        response = self.client.post(
            self.url,
            self.data
            | {"invited": f" T,U,{self.email_address},+1234000000\n,,invited@example.org", "preview_message": "True"},
        )
        self.assertIn("are registered to different identities", response.content.decode("utf-8"))


class MembershipClaimViewTests(BaseTestCase):
    def setUp(self):
        self.create_user()
        self.role = self.create_role()
        self.membership = Membership.objects.create(
            role=self.role,
            reason="Test",
            start_date=timezone.now().date(),
            expire_date=timezone.now().date() + datetime.timedelta(days=7),
        )
        self.url = "/membership/claim/"
        self.secret = Token.objects.create_invite_token(self.membership)
        self.client = Client()
        self.session = self.client.session
        self.session["invitation_code"] = self.secret
        self.session["invitation_code_time"] = timezone.now().isoformat()
        self.session.save()

    def test_claim_membership_without_code(self):
        del self.session["invitation_code"]
        self.session.save()
        self.client.force_login(self.user)
        response = self.client.get(self.url, follow=True)
        self.assertEqual(response.status_code, 403)
        self.assertIsNone(self.membership.identity)

    def test_claim_membership_without_code_time(self):
        del self.session["invitation_code_time"]
        self.session.save()
        self.client.force_login(self.user)
        response = self.client.get(self.url, follow=True)
        self.assertEqual(response.status_code, 403)
        self.assertIsNone(self.membership.identity)

    def test_claim_membership_with_invalid_code_time(self):
        self.session["invitation_code_time"] += "x"
        self.session.save()
        self.client.force_login(self.user)
        response = self.client.get(self.url, follow=True)
        self.assertEqual(response.status_code, 403)
        self.assertIsNone(self.membership.identity)

    def test_claim_membership(self):
        self.client.force_login(self.user)
        response = self.client.get(self.url, follow=True)
        self.assertEqual(response.status_code, 200)
        self.membership.refresh_from_db()
        self.assertIsNotNone(self.membership.identity)
        self.assertEqual(self.membership.identity, self.user.identity)

    def test_claim_membership_with_expired_code_time(self):
        self.session["invitation_code_time"] = (timezone.now() - datetime.timedelta(seconds=600)).isoformat()
        self.session.save()
        self.client.force_login(self.user)
        with self.settings(INVITATION_PROCESS_TIME=500):
            response = self.client.get(self.url)
        self.assertEqual(response.status_code, 302)
        self.membership.refresh_from_db()
        self.assertIsNone(self.membership.identity)
        self.assertEqual(response.url, "/")

    @mock.patch("kamu.utils.identity.SmsConnector")
    def test_claim_membership_with_sms_verification(self, mock_connector):
        self.client.force_login(self.user)
        self.membership.verify_phone_number = "+1234567890"
        self.membership.save()
        response = self.client.get(self.url, follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Send verification code by SMS", response.content.decode("utf-8"))
        response = self.client.post(self.url, {"resend_phone_code": True}, follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Send new code", response.content.decode("utf-8"))
        code = mock_connector.return_value.send_sms.call_args.args[1].split(" ")[-1]
        response = self.client.post(self.url, {"code": code}, follow=True)
        self.assertEqual(response.status_code, 200)
        self.membership.refresh_from_db()
        self.assertIsNotNone(self.membership.identity)
        self.assertEqual(self.membership.identity, self.user.identity)

    @mock.patch("kamu.utils.identity.SmsConnector")
    @patch("kamu.utils.audit.logger_audit")
    def test_claim_membership_with_sms_verification_existing_phone_number(self, mock_logger, mock_connector):
        self.client.force_login(self.user)
        self.membership.verify_phone_number = "+1234567890"
        self.membership.save()
        identity = self.create_identity(user=self.user)
        PhoneNumber.objects.create(identity=identity, number="+1234567890", verified=None)
        self.client.post(self.url, {"resend_phone_code": True}, follow=True)
        code = mock_connector.return_value.send_sms.call_args.args[1].split(" ")[-1]
        self.client.post(self.url, {"code": code}, follow=True)
        self.membership.refresh_from_db()
        self.assertEqual(self.membership.identity, self.user.identity)
        mock_logger.log.assert_has_calls(
            [
                call(20, "Verified phone number updated to identity Tester Mc.", extra=ANY),
            ]
        )
