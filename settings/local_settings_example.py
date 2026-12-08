"""
Example local settings file.

Copy this to local_settings.py and modify as needed.
"""

from collections.abc import Sequence
from typing import Any

DEBUG: bool = False

SECRET_KEY: str = "insecure-secret-key-change-for-production"

ALLOWED_HOSTS: list[str] = [".local", ".localhost", "127.0.0.1", "[::1]"]

# Service base URL for links in emails, scheme://url:port
SERVICE_LINK_URL: str = "https://localhost:8000"

# Set locale path for translations, otherwise app translations may get overridden.
LOCALE_PATHS = [
    "/path/to/kamu/kamu/locale",
]

# Database
# https://docs.djangoproject.com/en/dev/ref/settings/#databases
DATABASES: dict[str, dict[str, Any]] = {
    "default": {
        "ENGINE": "django.db.backends.mysql",
        "NAME": "kamu",
        "USER": "kamu",
        "PASSWORD": "kamu",
        "HOST": "localhost",
        "OPTIONS": {
            "init_command": "SET sql_mode='STRICT_TRANS_TABLES'",
        },
    }
}

try:
    from .local_logging import *
except ModuleNotFoundError:
    from .logging import *

SESSION_COOKIE_SECURE: bool = True
SESSION_COOKIE_HTTPONLY: bool = True
CSRF_COOKIE_SECURE: bool = True
CSRF_COOKIE_HTTPONLY: bool = True
SESSION_EXPIRE_AT_BROWSER_CLOSE: bool = True

TIME_ZONE: str = "Europe/Helsinki"

# Email backend, see https://docs.djangoproject.com/en/dev/topics/email/
# EMAIL_BACKEND = "django.core.mail.backends.smtp.EmailBackend"
EMAIL_BACKEND: str = "django.core.mail.backends.console.EmailBackend"

# Email address used as send address for error messages to site admins
SERVER_EMAIL: str = "noreply@example.org"

# Token verification posts will be sent from this address. Using DEFAULT_FROM_EMAIL if this is not set.
TOKEN_FROM_EMAIL: str = "noreply@example.org"

# Email address for accessibility contact
ACCESSIBILITY_CONTACT_EMAIL: str = "accessibility@example.org"

# Email address for the generic service help
SERVICE_CONTACT_EMAIL: str = "helpdesk@example.org"

# Maximum number of contacts allowed for user, per type (email address, phone number)
CONTACT_LIMIT: int = 3

# Used in locally created usernames, i.e. in email and SMS registration.
LOCAL_IDENTITY_SUFFIX: str = "@local_identity"

# Groups whose members have mass invite permissions top roles, up to INT members at time.
# Users must also have invite permissions to the role.
MASS_INVITE_PERMISSION_GROUPS: dict[str, int] = {
    "mass_invite_2": 2,
}

# Will receive notifications of changes if error 500 occurs
# Format should be a list of tuples of (Full name, email address).
# Example: [('John', 'john@example.com'), ('Mary', 'mary@example.com')]
# ADMINS = []

# Role hierarchy maximum depth, 1 = no hierarchy, 2 = parent and child, etc.
ROLE_HIERARCHY_MAXIMUM_DEPTH: int = 4

# If more roles are included in role listings, show filters. Default is 5, use 0 to always show filters.
ROLE_LIST_FILTER_LIMIT: int = 5

# Maximum length for group name in role.
ROLE_IAM_GROUP_MAX_LENGTH: int = 32
# Disallowed characters search regex for group name in role. Characters matching this regex cause rejection.
ROLE_IAM_GROUP_DISALLOWED_CHARACTER_REGEX: str = r"[^-0-9a-z]"

# Path to static files for collection
STATIC_ROOT: str = "/path/to/rr/static/"

# Used to generate tokens
TOKEN_SECRET_KEY: str = "insecure-hash-key-change-for-production"
# Time limit until a new token with same type and linke dobject can be created (in seconds)
TOKEN_TIME_LIMIT_NEW: int = 60
# Number of tries for verifying tokens
TOKEN_VERIFICATION_TRIES: int = 3
# Token lifetime (in seconds)
TOKEN_LIFETIME: int = 30 * 60  # 30 minutes
# Invite lifetime (in seconds)
TOKEN_LIFETIME_INVITE: int = 30 * 24 * 60 * 60  # 30 days
# How long registration process can take (in seconds)
INVITATION_PROCESS_TIME: int = 60 * 60  # 1 hour
# How long link identifier session variable is valid (in seconds)
LINK_IDENTIFIER_TIME_LIMIT: int = 5 * 60  # 5 minutes

# Memberships are flagged as expiring soon this many days in advance
EXPIRING_LIMIT_DAYS: int = 30  # 30 days

# If OIDC_LOGOUT_PATH are given and login-view is in OIDC_VIEWS,
# redirect user to logout url + redirect url, just before linking identifier.
# This is required if using mod_auth_openidc and multiple OIDC providers, as
# mod_auth_openidc does not support multiple simultaneous sessions.
OIDC_LOGOUT_PATH: str = "/login/redirecturi?logout="
OIDC_VIEWS: list[str] = ["login-google", "login-microsoft"]

# SAML_LOGOUT paths are used to redirect user back to Shibboleth SP process.
SAML_LOGOUT_LOCAL_PATH: str = "/Shibboleth.sso/default/Logout"
SAML_LOGOUT_SUOMIFI_PATH: str = "/Shibboleth.sso/suomifi/Logout"
SAML_LOGOUT_HAKA_PATH: str = "/Shibboleth.sso/haka/Logout"
SAML_LOGOUT_EDUGAIN_PATH: str = "/Shibboleth.sso/edugain/Logout"

# Uncomment login backends you want to activate.
AUTHENTICATION_BACKENDS: Sequence[str] = (
    # "django.contrib.auth.backends.ModelBackend",
    # "kamu.backends.ShibbolethLocalBackend",
    # "kamu.backends.ShibbolethEdugainBackend",
    # "kamu.backends.ShibbolethHakaBackend",
    # "kamu.backends.GoogleBackend",
    # "kamu.backends.MicrosoftBackend",
    # "kamu.backends.SuomiFiBackend",
    # "kamu.backends.EmailSMSBackend",
)

# Reset unverified or single contact authentication option after successful authentication.
# RESET_UNVERIFIED_CONTACT_AUTH_ALLOWED: bool = True
# RESET_SINGLE_CONTACT_AUTH_ALLOWED: bool = True

# Disallow setting assurance levels higher than this value manually.
# DISALLOW_SETTING_ASSURANCE_MANUALLY_HIGHER_THAN: int = 30  # High

# Disallow allowing unverified or single contact if assurance level is higher than this value.
# DISALLOW_UNVERIFIED_CONTACT_AUTH_WITH_ASSURANCE_HIGHER_THAN: int = 30  # High
# DISALLOW_SINGLE_CONTACT_AUTH_WITH_ASSURANCE_HIGHER_THAN: int = 30  # High

# List of group prefixes that are synced for each backend.
BACKEND_GROUP_PREFIXES: dict[str, list[str]] = {
    "kamu.backends.ShibbolethLocalBackend": ["grp-", "hy-", "sys-"],
}
# When logging in, remove user's groups that are matching prefixes from other backends.
REMOVE_GROUPS_WITH_OTHER_BACKENDS: bool = True

# Limit role owner access to listed backends
# LIMIT_OWNER_ACCESS_TO_BACKENDS: Sequence[str] = ("kamu.backends.ShibbolethLocalBackend",)

# Limit staff and superuser access to listed backends
# LIMIT_STAFF_ACCESS_TO_BACKENDS: Sequence[str] = ("kamu.backends.ShibbolethLocalBackend",)

# Limit staff and superuser access to listed ip ranges
# LIMIT_STAFF_ACCESS_TO_IPS: Sequence[str] = "127.0.0.1/16"

# Limit access to users with certain groups to ip ranges
# LIMIT_GROUP_ACCESS_TO_IPS: dict[str, list[str]] = {
#    "grp-admin": ["127.0.0.1/16"],
# }

# Emails with these domains are considered public and shown in identity search results
PUBLIC_EMAIL_DOMAINS: list[str] = ["example.net", "example.org"]
INTERNAL_EMAIL_DOMAINS: list[str] = ["example.com", "example.edu"]

# When searching identities, do not search names if matching identifier is found.
SKIP_NAME_SEARCH_IF_IDENTIFIER_MATCHES: bool = True

# When searching identities, do not show external search results which are also found from Kamu.
FILTER_KAMU_RESULTS_FROM_LDAP_RESULTS: bool = True
FILTER_KAMU_RESULTS_FROM_PERSONDB_RESULTS: bool = True

# Generic Helpdesk link and base for numeric links, including trailing /
HELP_LINK_BASE: str = "https://helpdesk.it.helsinki.fi/"
# Give HY IT Helpdesk link numbers to get localised URLs. Otherwise, give full URLs.
HELP_LINK_MANAGERS: str = "https://helpdesk.it.helsinki.fi/"
HELP_LINK_USERS: str = "https://helpdesk.it.helsinki.fi/"
HELP_LINK_ACCOUNTS: str = "10626"

# Services that are allowed to each light account. List of identifiers.
LIGHT_ACCOUNT_DEFAULT_SERVICES: list[str] = ["https://attributetest.it.helsinki.fi/sp"]

# If LDAP search would return more results, ask users to refine search.
LDAP_SEARCH_LIMIT: int = 50
# If Identity search would return more results, ask users to refine search.
KAMU_IDENTITY_SEARCH_LIMIT: int = 50
# If PersonDB name search would return more results, ask users to refine search.
PERSONDB_NAME_SEARCH_LIMIT: int = 50

# Should LDAP be searched in identity search or when inviting members.
LDAP_SEARCH_FOR_INVITES: bool = True  # Defaults to True
LDAP_SEARCH_FOR_IDENTITIES: bool = False  # Defaults to False
LDAP_SHOW_GROUP_MEMBER_LISTS: bool = False  # Defaults to False

# If LDAP group membership search would return more results, do not list members.
LDAP_GROUP_MEMBERS_SEARCH_LIMIT: int = 50  # Defaults to 50

# Should PersonDB be searched in identity search or when inviting members.
PERSONDB_SEARCH_FOR_INVITES: bool = False  # Defaults to False
PERSONDB_SEARCH_FOR_IDENTITIES: bool = False  # Defaults to False
# Should PersonDB be searched when authenticating user. If True, identifier is also searched from the PersonDB and
# Kamu identity will be searched with identifiers returned from the PersonDB (accounts and other unique identifiers).
PERSONDB_SEARCH_FOR_AUTH: bool = False  # Defaults to False

# List of account subtypes from which username is picked when importing from PersonDB.
PERSONDB_IMPORT_USERNAME_FROM_ACCOUNT_SUBTYPES: list[int] = [1000]

# List of account types and subtypes to ignore when checking for duplicate identities during PersonDB import.
# Separate administrator accounts for same person may raise error in identity creation, if not excluded.
PERSONDB_IMPORT_IGNORE_ACCOUNT_TYPES_IN_DUPLICATE_CHECK: list[int] = []
PERSONDB_IMPORT_IGNORE_ACCOUNT_SUBTYPES_IN_DUPLICATE_CHECK: list[int] = []

# If true, set allow authentication with unverified and/or single contact during PersonDB import, unless contacts are
# verified or there are skip conditions. By default, skip setting attributes if user has any accounts, FPIC or
# assurance level is at least high.
PERSONDB_IMPORT_SET_AUTH_ATTRIBUTES: bool = False
PERSONDB_IMPORT_SET_AUTH_ATTRIBUTES_SKIP_IF_ACCOUNT: bool = True
PERSONDB_IMPORT_SET_AUTH_ATTRIBUTES_SKIP_IF_FPIC: bool = True
PERSONDB_IMPORT_SET_AUTH_ATTRIBUTES_SKIP_IF_ASSURANCE_LEVEL: int = 30  # At least high.

LDAP_SETTINGS: dict[str, Any] = {
    "HOST": "127.0.0.1",
    "PORT": 389,
    "USER": "ou=ldapuser,dc=example,dc=org",
    "PASSWORD": "ldapuser_password",
    "SEARCH_BASE": "ou=users,dc=example,dc=org",
    "GROUP_MEMBERSHIP_SEARCH_FILTER": "(memberOf=cn={},ou=groups,dc=example,dc=org)",  # {} is replaced with group name
    # "TIMEOUT_SECONDS": 5,
    # "USE_LDAPS": True,
    # "CACERTFILE": "/path/to/cacert.pem",  # Not set or None to use system default
    # "IGNORE_TLS_CHECK": False,
}

ACCOUNT_API: dict[str, Any] = {
    "URL": "https://localhost/accountapi/v1/",
    "API_KEY": "change-api-key",
    "AUTH_HEADER": "apikey",
    # "TIMEOUT": 3,
    # "VERIFY_SSL": True
    # "CERT_FILE_PATH": "/path/to/cert.pem",
    # "KEY_FILE_PATH": "/path/to/key.pem",
    # "SUCCESS_CODES": [200, 201, 204],
    # "CONFIGURATION_ERROR_CODES": [400, 403, 500],
    # "CREATE_PATH": "create",
    # "DISABLE_PATH": "disable",
    # "ENABLE_PATH": "enable",
    # "UPDATE_PATH": "update",
    # "CHANGE_PASSWORD_PATH", "changePassword",
    # "UID_CHOICES_PATH": "generateUids",
    # "UID_CHOICES_NUMBER": 5,
}


CANDOUR_API = {
    "URL": "https://rest-test.candour.fi/v1/",
    "API_KEY": "change-api-key",
    "AUTH_HEADER": "X-Api-Key",
    "API_PUBLIC_KEY": "public-key",
    "TIMEOUT": 15,
    "CALLBACK_URL": "http://localhost:8000/identity/me/verify/",
    "SESSION_TIMEOUT_HOURS": 24,
    "REQUIRED_NAME_SCORE": 90,
    "TRIES": 5,
    # "VERIFY_SSL": True
    # "CERT_FILE_PATH": "/path/to/cert.pem",
    # "KEY_FILE_PATH": "/path/to/key.pem",
    # "SUCCESS_CODES": [200, 201, 204],
    # "CONFIGURATION_ERROR_CODES": [400, 403, 500],
}

ORGANISATION_API: dict[str, Any] = {
    "URL": "https://localhost/organisation/info/v2",
    "API_KEY": "change-api-key",
    "AUTH_HEADER": "X-Api-Key",
    # "TIMEOUT": 3,
    # "VERIFY_SSL": True
    # "CERT_FILE_PATH": "/path/to/cert.pem",
    # "KEY_FILE_PATH": "/path/to/key.pem",
    # "SUCCESS_CODES": [200, 201, 204],
    # "CONFIGURATION_ERROR_CODES": [400, 403, 500],
    # "STRUCTURE_PATH": "financeUnits",
    # "ABBREVIATION_PATH": "officialUnits",
    # "IDENTIFIER_KEY": "uniqueId",
    # "NAME_EN_KEY": "nameEn",
    # "NAME_FI_KEY": "nameFi",
    # "NAME_SV_KEY": "nameSv",
    # "CODE_KEY", "code",
    # "ABBREVIATION_KEY": "abbreviation",
}

PERSONDB_API: dict[str, Any] = {
    "URL": "https://localhost/persondb/v1/",
    "API_KEY": "change-api-key",
    "AUTH_HEADER": "apikey",
    # "TIMEOUT": 3,
    # "VERIFY_SSL": True
    # "CERT_FILE_PATH": "/path/to/cert.pem",
    # "KEY_FILE_PATH": "/path/to/key.pem",
    # "SUCCESS_CODES": [200],
    # "CONFIGURATION_ERROR_CODES": [400, 403, 500],
    # "GET_PERSON_PATH": "person",
    # "SEARCH_GENERIC_PATH": "searchperson",
    # "SEARCH_IDENTIFIER_PATH": "search",
    # "SEARCH_EMAIL_PATH": "search",
    # "SEARCH_PHONE_PATH": "search",
}

SMS_API: dict[str, Any] = {
    "URL": "https://api-gateway.example.org/sms/send",
    "API_KEY": "change-api-key",
    "AUTH_HEADER": "X-Api-Key",
    # "TIMEOUT": 3,
    # "VERIFY_SSL": True
    # "CERT_FILE_PATH": "/path/to/cert.pem",
    # "KEY_FILE_PATH": "/path/to/key.pem",
    # "SUCCESS_CODES": [200, 201, 204],
    # "CONFIGURATION_ERROR_CODES": [400, 403, 500],
}

# SMS messages will be logged instead of sent to API if SMS_DEBUG is True.
SMS_DEBUG: bool = False

# Actions to perform for external accounts. If value is create, create it through Accounts API.
# If value is URL, redirect user to that URL.
ACCOUNT_ACTIONS: dict[str, str] = {
    "lightaccount": "create",
    "account": "https://localhost/accountactivation",
    "externalaccount": "https://localhost/accountactivation",
    "adminaccount": "https://localhost/accountactivation",
}

# Used to show granted account types in membership invite and role view. List includes keys in ACCOUNT_ACTIONS.
AD_ACCOUNT_TYPES: list[str] = ["account"]
ADMIN_ACCOUNT_TYPES: list[str] = ["adminaccount"]

# Skip notifications for external account activation by default as there is no way to know if account is already
# created
SKIP_EXTERNAL_ACCOUNT_ACTIVATION_NOTIFICATIONS: bool = True

# External account affiliations for create and update actions. First one is used as primary affiliation.
ACCOUNT_AFFILIATIONS: dict[str, list[str]] = {
    "lightaccount": ["affiliate"],
}

# External account types for create and update actions
ACCOUNT_TYPES: dict[str, int | str] = {
    "lightaccount": 9,
}

# If user has a permission identified in this setting, unverified email address is given to Account API
# if verified is not available.
ACCOUNT_UNVERIFIED_EMAIL_PERMISSION: str = "unverified_email"

# Change what level of attribute or assurance is shown as verified in identity view.
# Check levels from kamu.models.Identity
# ASSURANCE_LEVEL_DISPLAY_AS_VERIFIED: int = 2
# ATTRIBUTE_VERIFICATION_LEVEL_DISPLAY_AS_VERIFIED: int = 3

# Change what level of attribute verifications are disabled for manual edit by user.
# ATTRIBUTE_VERIFICATION_LEVEL_UNEDITABLE: int = 3

# LDAP migration script settings
MIGRATION_LDAP_CUSTOM_SEARCH_FILTER: str = (
    "(&(schacExpiryDate>=20260416000000Z)(eduPersonPrimaryAffiliation=affiliate))"
)
MIGRATION_SKIP_CURRENT_ACCOUNT_RIGHT_SUBTYPES: list[str] = ["1000"]
ACCOUNT_RIGHTS_API_URL: str = "https://localhost/accountrights/current"

# Change which email addresses are used to send membership add emails.
# Options are "primary", "verified", "all" and "none".
# If "primary", the first verified, or first unverified if no verified addresses exist, email address is used.
# If "verified", all verified addresses are used, and if "all", all verified or unverified addresses are used.
# NEW_MEMBERSHIP_NOTIFICATION_RECIPIENTS: str = "primary"

# Allow merging identities when both have username defined. Default is False which means only identities
# without username can be combined with identities with username defined.
# MERGE_IDENTITIES_WITH_UID_CLASH: bool = False
