"""
Data used in tests and test data generation.
"""

import datetime
from typing import Any

from kamu.connectors.persondb import (
    Person,
    PersonAccount,
    PersonEmailAddress,
    PersonIdentifier,
    PersonPhoneNumber,
)
from kamu.models.identity import Identifier, Identity
from kamu.models.role import Permission, Requirement

CONTRACT_TEMPLATES: dict[str, Any] = {
    "nda": {
        "type": "nda",
        "name_en": "Non-disclosure agreement",
        "name_fi": "Salassapitosopimus",
        "name_sv": "Sekretessavtal",
        "text_en": "Non-disclosure agreement text.",
        "text_fi": "Salassapitosopimuksen teksti.",
        "text_sv": "Texten om sekretessavtal.",
        "public": True,
        "version": "1",
    },
    "textcontract": {
        "type": "textcontract",
        "name_en": "Test contract",
        "name_fi": "Testisopimus",
        "name_sv": "Testkontrakt",
        "text_en": "Test contract test.",
        "text_fi": "Salassapitosopimuksen teksti.",
        "text_sv": "Testkontrakttext.",
        "public": True,
        "version": "1",
    },
    "secretcontract": {
        "type": "secretcontract",
        "name_en": "Secret contract",
        "name_fi": "Salainen sopimus",
        "name_sv": "Hemligt kontrakt",
        "text_en": "Secret contract test.",
        "text_fi": "Salaisen sopimuksen teksti.",
        "text_sv": "Hemlig kontraktstext.",
        "public": False,
        "version": "1",
    },
}

COUNTRIES: dict[str, Any] = {
    "FI": {"code": "FI", "name_fi": "Suomi", "name_en": "Finland", "name_sv": "Finland"},
    "SE": {
        "code": "SE",
        "name_fi": "Ruotsi",
        "name_en": "Sweden",
        "name_sv": "Sverige",
    },
}

ORGANISATIONS: dict[str, Any] = {
    "testorg": {
        "identifier": "testorg",
        "abbreviation": "TO",
        "name_en": "Test organisation",
        "name_fi": "Testiorganisaatio",
        "name_sv": "Testorganisation",
        "code": "orgmain",
        "parent": None,
    },
    "research": {
        "identifier": "research",
        "abbreviation": "R",
        "name_en": "Research",
        "name_fi": "Tutkimus",
        "name_sv": "Forskning",
        "code": "orgresearch",
        "parent": "testorg",
    },
    "studies": {
        "identifier": "studies",
        "abbreviation": "S",
        "name_en": "Studies",
        "name_fi": "Opetus",
        "name_sv": "Studier",
        "code": "orgstudies",
        "parent": "testorg",
    },
    "external": {
        "identifier": "external",
        "abbreviation": "E",
        "name_en": "External organisation",
        "name_fi": "Ulkoinen organisaatio",
        "name_sv": "Extern organisation",
        "code": "orgexternal",
        "parent": "research",
    },
}

PERMISSIONS: dict[str, Any] = {
    "account": {
        "type": Permission.Type.ACCOUNT,
        "identifier": "account-id",
        "value": "account",
        "name_en": "User account",
        "name_fi": "Käyttäjätunnus",
        "name_sv": "Användarnamn",
        "description_en": "Basic user account",
        "description_fi": "Normaali käyttäjätunnus",
        "description_sv": "Normalt användarnamn",
        "cost": 130,
    },
    "lightaccount": {
        "type": Permission.Type.ACCOUNT,
        "identifier": "lightaccount-id",
        "value": "lightaccount",
        "name_en": "Lightaccount",
        "name_fi": "Kevyttunnus",
        "name_sv": "Lättkonto",
        "description_en": "User account with limited Access",
        "description_fi": "Käyttäjätunnus rajoitetulla pääsyllä",
        "description_sv": "Användarkonto med begränsad åtkomst",
        "cost": 5,
    },
    "externalaccount": {
        "type": Permission.Type.ACCOUNT,
        "identifier": "externalaccount",
        "value": "externalaccount",
        "name_en": "External account",
        "name_fi": "Ulkoinen tunnus",
        "name_sv": "Extern konto",
        "description_en": "External account",
        "description_fi": "Ulkoinen tunnus",
        "description_sv": "Extern konto",
        "cost": 5,
    },
    "service": {
        "type": Permission.Type.SERVICE,
        "identifier": "service",
        "value": "service-identifier-1",
        "name_en": "Service 1",
        "name_fi": "Palvelu 1",
        "name_sv": "Tjänst 1",
        "description_en": "Service provider",
        "description_fi": "Palveluntarjoaja",
        "description_sv": "Tjänsteleverantör",
        "cost": 2,
    },
}

REQUIREMENTS: dict[str, Any] = {
    "contract_nda": {
        "name_en": "NDA signed",
        "name_fi": "Salassapitositoumus allekirjoitettu",
        "name_sv": "Sekretessavtal undertecknat",
        "type": Requirement.Type.CONTRACT,
        "value": "nda",
        "grace": 0,
    },
    "contract_secretcontract": {
        "name_en": "Secret contract signed",
        "name_fi": "Salainen sopimus allekirjoitettu",
        "name_sv": "Hemligt kontrakt undertecknat",
        "type": Requirement.Type.CONTRACT,
        "value": "secretcontract",
        "grace": 0,
    },
    "attribute_phone_number": {
        "name_en": "Phone number given",
        "name_fi": "Puhelinnumero annettu",
        "name_sv": "Telefonnummer angivet",
        "type": Requirement.Type.ATTRIBUTE,
        "value": "phone_number",
        "grace": 30,
    },
    "assurance": {
        "name_en": "Assurance level high",
        "name_fi": "Varmennustaso korkea",
        "name_sv": "Varmenningsnivå hög",
        "type": Requirement.Type.ASSURANCE,
        "value": "",
        "level": 30,
        "grace": 0,
    },
}

ROLES: dict[str, Any] = {
    "ext_employee": {
        "identifier": "ext_employee",
        "name_en": "External employee",
        "name_fi": "Muun yrityksen työntekijä",
        "name_sv": "Extern anställd",
        "description_en": "External employee.",
        "description_fi": "Muun yrityksen työntekijä.",
        "description_sv": "Extern styrelseledamot.",
        "maximum_duration": 365,
        "notification_email_address": "hr@example.org",
        "notification_language": "en",
        "organisation": "external",
    },
    "consultant": {
        "identifier": "consultant",
        "name_en": "Consultant",
        "name_fi": "Konsultti",
        "name_sv": "Konsult",
        "description_en": "External consultant.",
        "description_fi": "Ulkopuolinen konsultti.",
        "description_sv": "Extern konsult.",
        "maximum_duration": 180,
        "notification_email_address": "hr@example.org",
        "notification_language": "sv",
        "organisation": "research",
    },
    "ext_research": {
        "identifier": "ext_research",
        "name_en": "Research group external member",
        "name_fi": "Tutkimusryhmän ulkoinen jäsen",
        "name_sv": "Forskningsgrupp extern medlem",
        "description_en": "Research group external member.",
        "description_fi": "Tutkimusryhmän ulkoinen jäsen.",
        "description_sv": "Forskningsgrupp extern medlem.",
        "maximum_duration": 90,
        "notification_email_address": "research@example.org",
        "notification_language": "en",
        "organisation": "research",
    },
    "guest_student": {
        "identifier": "guest_student",
        "name_en": "Guest student",
        "name_fi": "Vieraileva opiskelija",
        "name_sv": "Gäststudent",
        "description_en": "Guest student.",
        "description_fi": "Vieraileva opiskelija.",
        "description_sv": "Gäststudent.",
        "maximum_duration": 30,
        "notification_email_address": "teaching@example.org",
        "notification_language": "en",
        "organisation": "studies",
    },
    "ext_board": {
        "identifier": "ext_board",
        "name_en": "External board member",
        "name_fi": "Hallituksen ulkoinen jäsen",
        "name_sv": "Extern styrelseledamot",
        "description_en": "External board member",
        "description_fi": "Hallituksen ulkoinen jäsen",
        "description_sv": "Extern styrelseledamot",
        "maximum_duration": 365,
        "notification_email_address": "hr@example.org",
        "notification_language": "fi",
        "organisation": "testorg",
    },
}

USERS: dict[str, Any] = {
    "user": {"username": "user", "password": "user_pass", "first_name": "Tester", "last_name": "Mc. User"},
    "superuser": {
        "username": "superuser",
        "password": "superuser_pass",
        "first_name": "Dr. Super",
        "last_name": "User",
        "is_superuser": True,
        "is_staff": True,
    },
    "admin": {
        "username": "admin",
        "password": "admin_pass",
        "first_name": "Admin",
        "last_name": "Admin",
        "is_superuser": True,
        "is_staff": True,
    },
    "approver": {
        "username": "approver",
        "password": "approver_pass",
        "first_name": "Mr. App",
        "last_name": "Approver",
    },
    "inviter": {"username": "inviter", "password": "inviter_pass", "first_name": "In", "last_name": "Inviter"},
    "owner": {"username": "owner", "password": "owner_pass", "first_name": "Prof. O", "last_name": "Owner"},
}

PERSONS: dict[str, Any] = {
    "tester": Person(
        person_uuid="12345678-1234-1234-1234-123456789012",
        given_names="Tester",
        given_names_verification=Identity.VerificationMethod.EXTERNAL,
        surname="Mr. User",
        surname_verification=Identity.VerificationMethod.EXTERNAL,
        given_name_display="Test",
        surname_display="User",
        date_of_birth=datetime.date(1981, 1, 1),
        date_of_birth_verification=Identity.VerificationMethod.SELF_ASSURED,
        fpic="010181-900C",
        fpic_verification=Identity.VerificationMethod.STRONG,
        trust_level=Identity.AssuranceLevel.HIGH,
        preferred_language="fi",
        nationality=None,
        email_addresses=frozenset(
            [
                PersonEmailAddress(address="tester@example.org", verified=True, public=True),
                PersonEmailAddress(address="tester@example.com", verified=False, public=False),
            ]
        ),
        phone_numbers=frozenset(
            [
                PersonPhoneNumber(number="+358401234567", verified=True, public=True),
                PersonPhoneNumber(number="+358501234567", verified=False, public=False),
            ]
        ),
        identifiers=frozenset(
            [
                PersonIdentifier(
                    type=Identifier.Type.PERSON,
                    value="12345678-1234-1234-1234-123456789012",
                    verification_level=Identity.VerificationMethod.UNVERIFIED,
                ),
                PersonIdentifier(
                    type=Identifier.Type.FPIC,
                    value="010181-900C",
                    verification_level=Identity.VerificationMethod.STRONG,
                ),
            ]
        ),
        accounts=frozenset(
            [
                PersonAccount(username="testuser", account_type=1, account_subtype=1000),
                PersonAccount(username="adminuser", account_type=8, account_subtype=8000),
            ]
        ),
    ),
    "accountless": Person(
        person_uuid="12345678-1234-1234-1234-123456789099",
        given_names="Accountless",
        given_names_verification=Identity.VerificationMethod.EXTERNAL,
        surname="User",
        surname_verification=Identity.VerificationMethod.EXTERNAL,
        given_name_display="Test",
        surname_display="User",
        date_of_birth=datetime.date(1981, 1, 1),
        date_of_birth_verification=Identity.VerificationMethod.SELF_ASSURED,
        fpic="",
        fpic_verification=Identity.VerificationMethod.UNVERIFIED,
        trust_level=Identity.AssuranceLevel.MEDIUM,
        preferred_language="sv",
        nationality=None,
        email_addresses=frozenset(
            [
                PersonEmailAddress(address="tester@example.com", verified=False, public=False),
            ]
        ),
        phone_numbers=frozenset([]),
        identifiers=frozenset(
            [
                PersonIdentifier(
                    type=Identifier.Type.PERSON,
                    value="12345678-1234-1234-1234-123456789099",
                    verification_level=Identity.VerificationMethod.UNVERIFIED,
                ),
            ]
        ),
        accounts=frozenset([]),
    ),
}
