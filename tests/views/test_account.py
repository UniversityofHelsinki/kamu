"""
View tests for accounts.
"""

import secrets
import string
from unittest import mock
from unittest.mock import ANY, call

from django.contrib.auth.models import Permission
from django.core import mail
from django.test import Client, override_settings

from kamu.models.account import Account, AccountSynchronization
from kamu.models.role import Permission as RolePermission
from tests.setup import BaseTestCase


class AccountApiResponseMock:
    def __init__(self, status: int = 200, content: str = '{"uid": "1k234567"}'):
        self.status_code = status
        self.content = content


class AccountTests(BaseTestCase):
    def setUp(self):
        super().setUp()
        self.role = self.create_role("consultant")
        self.permission = self.create_permission("lightaccount")
        self.permission_service = self.create_permission("service")
        self.role.permissions.add(self.permission)
        self.role.permissions.add(self.permission_service)
        self.identity = self.create_identity(user=True, email=True)
        self.membership = self.create_membership(
            self.role, self.identity, start_delta_days=-2, expire_delta_days=1, approver=self.identity.user
        )
        self.client = Client()
        self.client.force_login(self.user)

    def test_view_account_list(self):
        response = self.client.get(f"/identity/{self.identity.pk}/account/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("You do not have any user accounts", response.content.decode("utf-8"))
        self.assertIn("Limited user account", response.content.decode("utf-8"))

    def test_view_account_list_with_account(self):
        self.create_account()
        response = self.client.get(f"/identity/{self.identity.pk}/account/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("Manage account", response.content.decode("utf-8"))

    def test_view_account_list_external_link(self):
        self.permission_account = self.create_permission("account")
        self.role.permissions.add(self.permission_account)
        response = self.client.get(f"/identity/{self.identity.pk}/account/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("Manage in external service", response.content.decode("utf-8"))

    def test_view_account_multiple_same_permissions_create_one_link(self):
        self.permission_account = self.create_permission("account")
        self.role.permissions.add(self.permission_account)
        another_permission = RolePermission.objects.create(
            identifier="another_permission",
            name_en="TEST_PERMISSION",
            type=self.permission_account.type,
            value=self.permission_account.value,
            cost=0,
        )
        self.role.permissions.add(another_permission)
        response = self.client.get(f"/identity/{self.identity.pk}/account/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(self.permission_account.name(), response.content.decode("utf-8"))
        self.assertNotIn(another_permission.name(), response.content.decode("utf-8"))

    def test_view_account_create_view(self):
        response = self.client.get(f"/identity/{self.identity.pk}/account/lightaccount/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(
            "The limited user account will be created with the following information", response.content.decode("utf-8")
        )
        self.assertIn("Service 1", response.content.decode("utf-8"))

    @mock.patch("kamu.connectors.account.AccountApiConnector.get_uid_choices")
    @override_settings(ALLOW_TEST_FPIC=True)
    def test_account_choice_exclusions(self, mock_connector_get):
        mock_connector_get.return_value = ["1k234567"]
        self.identity.fpic = "010181-900C"
        self.identity.save()
        response = self.client.get(f"/identity/{self.identity.pk}/account/lightaccount/", follow=True)
        self.assertEqual(response.status_code, 200)
        mock_connector_get.assert_called_with(number=5, exclude_chars="cemrstu", exclude_string="900")

    def test_view_account_create_invalid_password(self):
        data = {
            "password": "password",
            "confirm_password": "password",
        }
        response = self.client.post(f"/identity/{self.identity.pk}/account/lightaccount/", data)
        self.assertIn("This password is too short.", response.content.decode("utf-8"))
        self.assertIn("This password is too common.", response.content.decode("utf-8"))
        self.assertIn("Minimum 15 characters", response.content.decode("utf-8"))

    @mock.patch("kamu.connectors.account.AccountApiConnector.api_call_get")
    @mock.patch("kamu.connectors.account.AccountApiConnector.api_call_post")
    @mock.patch("kamu.utils.audit.logger_audit")
    def test_view_account_create(self, mock_logger, mock_connector_post, mock_connector_get):
        # User is redirected to identity details after creating an account
        mock_connector_post.return_value = AccountApiResponseMock()
        mock_connector_get.return_value = AccountApiResponseMock(content='["1k234567", "2k234567"]')

        password = "".join(secrets.choice(string.ascii_letters) for _ in range(20))
        data = {
            "uid": "1k234567",
            "password": password,
            "confirm_password": password,
        }
        response = self.client.post(f"/identity/{self.identity.pk}/account/lightaccount/", data, follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Account created", response.content.decode("utf-8"))
        self.assertIn("Identity information", response.content.decode("utf-8"))
        self.assertTrue(Account.objects.filter(identity=self.identity).exists())
        mock_logger.log.assert_has_calls(
            [
                call(20, "Account created: 1k234567", extra=ANY),
            ]
        )
        self.assertIn("Your limited user account is ready", mail.outbox[0].subject)

    @mock.patch("kamu.connectors.account.AccountApiConnector.api_call_get")
    @mock.patch("kamu.connectors.account.AccountApiConnector.api_call_post")
    @mock.patch("kamu.utils.audit.logger_audit")
    def test_view_account_api_failure(self, mock_logger, mock_connector_post, mock_connector_get):
        mock_connector_post.return_value = AccountApiResponseMock(status=500)
        mock_connector_get.return_value = AccountApiResponseMock(content='["uid1", "uid2"]')
        password = "".join(secrets.choice(string.ascii_letters) for _ in range(20))
        data = {
            "uid": "uid1",
            "password": password,
            "confirm_password": password,
        }
        response = self.client.post(f"/identity/{self.identity.pk}/account/lightaccount/", data, follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Creation of limited user account failed", response.content.decode("utf-8"))
        self.assertFalse(Account.objects.filter(identity=self.identity).exists())
        mock_logger.log.assert_has_calls(
            [
                call(30, "Account of type lightaccount creation failed: Account API error, status: 500", extra=ANY),
            ]
        )

    @mock.patch("kamu.utils.audit.logger_audit")
    def test_view_account(self, mock_logger):
        account = self.create_account()
        response = self.client.get(f"/account/{account.pk}/", follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("User account details", response.content.decode("utf-8"))
        self.assertIn("Change your user account password", response.content.decode("utf-8"))
        mock_logger.log.assert_has_calls(
            [
                call(20, "Read account information", extra=ANY),
            ]
        )

    @mock.patch("kamu.utils.audit.logger_audit")
    def test_view_account_permission_expired(self, mock_logger):
        """
        If permission has expired, account status is changed to expired and as disabling account
        fails in this test, account is added to synchronization queue.
        """
        account = self.create_account()
        self.role.permissions.remove(self.permission)
        AccountSynchronization.objects.all().delete()
        response = self.client.get(f"/account/{account.pk}/", follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("User account details", response.content.decode("utf-8"))
        self.assertIn("Your permission to this account has expired", response.content.decode("utf-8"))
        self.assertEqual(AccountSynchronization.objects.count(), 1)
        mock_logger.log.assert_has_calls(
            [
                call(20, "Read account information", extra=ANY),
            ]
        )

    @mock.patch("kamu.connectors.account.AccountApiConnector.api_call_post")
    @mock.patch("kamu.utils.audit.logger_audit")
    def test_view_account_disable_status(self, mock_logger, mock_connector):
        mock_connector.return_value = AccountApiResponseMock()
        account = self.create_account()
        data = {"disable_account": True}
        response = self.client.post(f"/account/{account.pk}/", data, follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Account disabled", response.content.decode("utf-8"))
        account.refresh_from_db()
        self.assertEqual(account.status, Account.Status.DISABLED)
        mock_logger.log.assert_has_calls(
            [
                call(20, "Account disabled: 1k234567", extra=ANY),
                call(20, "Read account information", extra=ANY),
            ]
        )

    @mock.patch("kamu.connectors.account.AccountApiConnector.api_call_post")
    @mock.patch("kamu.utils.audit.logger_audit")
    def test_view_account_enable_status(self, mock_logger, mock_connector):
        mock_connector.return_value = AccountApiResponseMock()
        account = self.create_account(status=Account.Status.DISABLED)
        data = {"enable_account": True}
        response = self.client.post(f"/account/{account.pk}/", data, follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Account enabled", response.content.decode("utf-8"))
        account.refresh_from_db()
        self.assertEqual(account.status, Account.Status.ENABLED)
        mock_logger.log.assert_has_calls(
            [
                call(20, "Account enabled: 1k234567", extra=ANY),
                call(20, "Read account information", extra=ANY),
            ]
        )

    @mock.patch("kamu.connectors.account.AccountApiConnector.api_call_post")
    def test_view_account_enable_status_without_permission(self, mock_connector):
        mock_connector.return_value = AccountApiResponseMock()
        account = self.create_account(status=Account.Status.DISABLED)
        data = {"enable_account": True}
        self.permission.delete()
        response = self.client.post(f"/account/{account.pk}/", data, follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Your permission to this account has expired", response.content.decode("utf-8"))
        account.refresh_from_db()
        self.assertEqual(account.status, Account.Status.EXPIRED)

    def test_view_lock_account_without_permission(self):
        account = self.create_account()
        data = {"lock_account": True}
        response = self.client.post(f"/account/{account.pk}/", data, follow=True)
        self.assertEqual(response.status_code, 403)

    def test_view_unlock_account_without_permission(self):
        account = self.create_account(status=Account.Status.LOCKED)
        data = {"unlock_account": True}
        response = self.client.post(f"/account/{account.pk}/", data, follow=True)
        self.assertEqual(response.status_code, 403)

    def test_view_locked_account(self):
        account = self.create_account(status=Account.Status.LOCKED)
        response = self.client.get(f"/account/{account.pk}/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("This account has been locked by IT services.", response.content.decode("utf-8"))
        self.assertNotIn("Password reset", response.content.decode("utf-8"))

    @mock.patch("kamu.connectors.account.AccountApiConnector.api_call_post")
    def test_view_modify_locked_account(self, mock_connector):
        account = self.create_account(status=Account.Status.LOCKED)
        data = {"enable_account": True}
        response = self.client.post(f"/account/{account.pk}/", data, follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Cannot modify locked account", response.content.decode("utf-8"))
        mock_connector.assert_not_called()

    @mock.patch("kamu.connectors.account.AccountApiConnector.api_call_post")
    def test_view_lock_account(self, mock_connector):
        mock_connector.return_value = AccountApiResponseMock()
        account = self.create_account()
        superuser = self.create_superuser()
        self.client.force_login(superuser)
        data = {"lock_account": True}
        response = self.client.post(f"/account/{account.pk}/", data, follow=True)
        self.assertEqual(response.status_code, 200)
        account.refresh_from_db()
        self.assertEqual(account.status, Account.Status.LOCKED)

    @mock.patch("kamu.connectors.account.AccountApiConnector.api_call_post")
    def test_view_unlock_account(self, mock_connector):
        permission = Permission.objects.get(codename="lock_accounts")
        self.user.user_permissions.add(permission)
        mock_connector.return_value = AccountApiResponseMock()
        account = self.create_account(status=Account.Status.LOCKED)
        data = {"unlock_account": True}
        response = self.client.post(f"/account/{account.pk}/", data, follow=True)
        self.assertEqual(response.status_code, 200)
        account.refresh_from_db()
        self.assertEqual(account.status, Account.Status.DISABLED)

    @mock.patch("kamu.connectors.account.AccountApiConnector.api_call_post")
    def test_view_unlock_expired_account(self, mock_connector):
        self.permission.delete()
        permission = Permission.objects.get(codename="lock_accounts")
        self.user.user_permissions.add(permission)
        mock_connector.return_value = AccountApiResponseMock()
        account = self.create_account(status=Account.Status.EXPIRED)
        data = {"unlock_account": True}
        response = self.client.post(f"/account/{account.pk}/", data, follow=True)
        self.assertEqual(response.status_code, 200)
        account.refresh_from_db()
        self.assertEqual(account.status, Account.Status.EXPIRED)

    @mock.patch("kamu.connectors.account.AccountApiConnector.api_call_post")
    @mock.patch("kamu.utils.audit.logger_audit")
    def test_view_account_reset_password(self, mock_logger, mock_connector):
        mock_connector.return_value = AccountApiResponseMock()
        account = self.create_account()
        password = "".join(secrets.choice(string.ascii_letters) for _ in range(20))
        data = {
            "password": password,
            "confirm_password": password,
        }
        response = self.client.post(f"/account/{account.pk}/", data, follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Password reset", response.content.decode("utf-8"))
        mock_logger.log.assert_has_calls(
            [
                call(20, "Password reset: 1k234567", extra=ANY),
                call(20, "Read account information", extra=ANY),
            ]
        )
        self.assertIn("Password changed: 1k234567", mail.outbox[0].subject)

    def test_view_add_account_sync_on_identity_save(self):
        account = self.create_account()
        self.identity.given_name_display = "Updated"
        self.identity.save()
        self.assertEqual(account.accountsynchronization_set.all().count(), 1)
        updated_at = account.accountsynchronization_set.first().updated_at
        self.identity.save()
        self.assertEqual(account.accountsynchronization_set.all().count(), 1)
        self.assertGreater(account.accountsynchronization_set.first().updated_at, updated_at)

    def test_view_notification_no_accounts(self):
        self.role.permissions.remove(self.permission)
        response = self.client.get(f"/identity/{self.identity.pk}/")
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("You can activate a new user account", response.content.decode("utf-8"))

    def test_view_notification_of_available_account(self):
        response = self.client.get(f"/identity/{self.identity.pk}/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("You can activate a new user account", response.content.decode("utf-8"))
        self.assertIn("Activate account", response.content.decode("utf-8"))

    @override_settings(SKIP_EXTERNAL_ACCOUNT_ACTIVATION_NOTIFICATIONS=False)
    def test_view_notification_of_available_external_account(self):
        self.permission_account = self.create_permission("externalaccount")
        self.role.permissions.add(self.permission_account)
        response = self.client.get(f"/identity/{self.identity.pk}/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(
            'You can activate a new user account of type "External account"', response.content.decode("utf-8")
        )
        self.assertIn("Continue to external service to activate account", response.content.decode("utf-8"))

    @override_settings(SKIP_EXTERNAL_ACCOUNT_ACTIVATION_NOTIFICATIONS=True)
    def test_view_skip_notification_of_available_external_account(self):
        self.permission_account = self.create_permission("externalaccount")
        self.role.permissions.add(self.permission_account)
        response = self.client.get(f"/identity/{self.identity.pk}/")
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(
            'You can activate a new user account of type "External account"', response.content.decode("utf-8")
        )
        self.assertNotIn("Continue to external service to activate account", response.content.decode("utf-8"))
