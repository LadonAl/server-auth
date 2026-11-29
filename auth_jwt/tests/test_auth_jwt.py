# Copyright 2021 ACSONE SA/NV
# License LGPL-3.0 or later (http://www.gnu.org/licenses/lgpl).

import contextlib
import time
from unittest.mock import Mock, patch

import jwt

import odoo.http
from odoo.exceptions import ValidationError
from odoo.tests.common import TransactionCase
from odoo.tools import mute_logger
from odoo.tools.misc import DotDict
from odoo.tools.safe_eval import safe_eval

from ..exceptions import (
    AmbiguousJwtValidator,
    ConfigurationError,
    JwtValidatorNotFound,
    UnauthorizedCompositeJwtError,
    UnauthorizedInvalidToken,
    UnauthorizedMalformedAuthorizationHeader,
    UnauthorizedMissingAuthorizationHeader,
    UnauthorizedPartnerNotFound,
)


class TestAuthMethod(TransactionCase):
    @contextlib.contextmanager
    def _mock_request(self, authorization):
        environ = {}
        if authorization:
            environ["HTTP_AUTHORIZATION"] = authorization
        request = Mock(
            context={},
            db=self.env.cr.dbname,
            uid=None,
            httprequest=Mock(environ=environ),
            session=DotDict(),
            env=self.env,
            cr=self.env.cr,
        )
        # These attributes are added upon successful auth, so make sure
        # calling hasattr on the mock when they are not yet set returns False.
        del request.jwt_payload
        del request.jwt_partner_id

        with contextlib.ExitStack() as s:
            if hasattr(odoo.http, "request_var"):
                token = odoo.http.request_var.set(request)
                s.callback(lambda: odoo.http.request_var.reset(token))
            elif hasattr(odoo.http, "_request_stack"):
                odoo.http._request_stack.push(request)
                s.callback(odoo.http._request_stack.pop)
            yield request

    def _create_token(
        self,
        key="thesecret012345678901234567890123456789",
        audience="me",
        issuer="http://the.issuer",
        exp_delta=100,
        nbf=None,
        email=None,
    ):
        payload = {"aud": audience, "iss": issuer, "exp": time.time() + exp_delta}
        if email:
            payload["email"] = email
        if nbf:
            payload["nbf"] = nbf
        return jwt.encode(payload, key=key, algorithm="HS256")

    @contextlib.contextmanager
    def _create_validator(
        self,
        name,
        audience="me",
        issuer="http://the.issuer",
        secret_key="thesecret012345678901234567890123456789",
        partner_id_required=False,
        static_user_id=1,
    ):
        v = self.env["auth.jwt.validator"].create(
            {
                "name": name,
                "signature_type": "secret",
                "secret_algorithm": "HS256",
                "secret_key": secret_key,
                "audience": audience,
                "issuer": issuer,
                "user_id_strategy": "static",
                "static_user_id": static_user_id,
                "partner_id_strategy": "email",
                "partner_id_required": partner_id_required,
            }
        )
        try:
            yield v
        finally:
            v.unlink()

    def test_missing_authorization_header(self):
        with (
            self._create_validator("validator"),
            self._mock_request(authorization=None),
            self.assertRaises(UnauthorizedMissingAuthorizationHeader),
        ):
            self.env["ir.http"]._auth_method_jwt(validator_name="validator")

    def test_malformed_authorization_header(self):
        with self._create_validator("validator"):
            for authorization in (
                "a",
                "Bearer",
                "Bearer ",
                "Bearer x y",
                "Bearer token ",
                "bearer token",
            ):
                with (
                    self._mock_request(authorization=authorization),
                    self.assertRaises(UnauthorizedMalformedAuthorizationHeader),
                ):
                    self.env["ir.http"]._auth_method_jwt(validator_name="validator")

    def test_auth_method_valid_token(self):
        with self._create_validator("validator"):
            authorization = "Bearer " + self._create_token()
            with self._mock_request(authorization=authorization):
                self.env["ir.http"]._auth_method_jwt_validator()

    def test_authenticate_explicit_jwt(self):
        # core calls _auth_method_<auth>(routing) since 20.0
        with self._create_validator("validator"):
            authorization = "Bearer " + self._create_token()
            with self._mock_request(authorization=authorization) as request:
                self.env["ir.http"]._authenticate_explicit({"auth": "jwt_validator"})
                self.assertEqual(request.jwt_payload["aud"], "me")

    def test_authenticate_explicit_jwt_cookie_mode(self):
        with self._create_validator("validator") as validator:
            validator.write({"cookie_enabled": True, "cookie_name": "validator_cookie"})
            authorization = "Bearer " + self._create_token()
            with self._mock_request(authorization=authorization) as request:
                self.env["ir.http"]._authenticate_explicit({"auth": "jwt_validator"})
                request.future_response.set_cookie.assert_called_once()

    def test_authenticate_explicit_public_or_jwt(self):
        with self._create_validator("validator"):
            routing = {"auth": "public_or_jwt_validator"}
            with self._mock_request(authorization=None) as request:
                self.env["ir.http"]._authenticate_explicit(routing)
                self.assertFalse(hasattr(request, "jwt_payload"))
            authorization = "Bearer " + self._create_token()
            with self._mock_request(authorization=authorization) as request:
                self.env["ir.http"]._authenticate_explicit(routing)
                self.assertEqual(request.jwt_payload["aud"], "me")

    def test_auth_method_valid_token_two_validators_one_bad_issuer(self):
        with (
            self._create_validator("validator2", issuer="http://other.issuer"),
            self._create_validator("validator3"),
        ):
            authorization = "Bearer " + self._create_token()
            with self._mock_request(authorization=authorization):
                # first validator rejects the token because of invalid audience
                with self.assertRaises(UnauthorizedInvalidToken):
                    self.env["ir.http"]._auth_method_jwt_validator2()
                # second validator accepts the token
                self.env["ir.http"]._auth_method_jwt_validator3()

    def test_auth_method_valid_token_two_validators_one_bad_issuer_chained(self):
        with (
            self._create_validator(
                "validator2", issuer="http://other.issuer"
            ) as validator2,
            self._create_validator("validator3") as validator3,
        ):
            validator2.next_validator_id = validator3

            authorization = "Bearer " + self._create_token()
            with self._mock_request(authorization=authorization):
                # Validator2 rejects the token because of invalid issuer but chain
                # on validator3 which accepts it
                self.env["ir.http"]._auth_method_jwt_validator2()

    def test_auth_method_valid_token_two_validators_one_bad_audience(self):
        with (
            self._create_validator("validator2", audience="bad"),
            self._create_validator("validator3"),
        ):
            authorization = "Bearer " + self._create_token()
            with self._mock_request(authorization=authorization):
                # first validator rejects the token because of invalid audience
                with self.assertRaises(UnauthorizedInvalidToken):
                    self.env["ir.http"]._auth_method_jwt_validator2()
                # second validator accepts the token
                self.env["ir.http"]._auth_method_jwt_validator3()

    def test_auth_method_valid_token_two_validators_one_bad_audience_chained(self):
        with (
            self._create_validator("validator2", audience="bad") as validator2,
            self._create_validator("validator3") as validator3,
        ):
            validator2.next_validator_id = validator3
            authorization = "Bearer " + self._create_token()
            with self._mock_request(authorization=authorization):
                self.env["ir.http"]._auth_method_jwt_validator2()

    def test_auth_method_invalid_token(self):
        # Test invalid token via _auth_method_jwt
        # Other types of invalid tokens are unit tested elswhere.
        with self._create_validator("validator4"):
            authorization = "Bearer " + self._create_token(audience="bad")
            with (
                self._mock_request(authorization=authorization),
                self.assertRaises(UnauthorizedInvalidToken),
            ):
                self.env["ir.http"]._auth_method_jwt_validator4()

    def test_auth_method_invalid_token_on_chain(self):
        with (
            self._create_validator(
                "validator",
                issuer="http://other.issuer",
            ) as validator1,
            self._create_validator(
                "validator2",
                audience="bad audience",
            ) as validator2,
            self._create_validator(
                "validator3",
                secret_key="bad key 012345678901234567890123456789",
            ) as validator3,
            self._create_validator(
                "validator4",
                issuer="http://other.issuer",
                audience="bad audience",
            ) as validator4,
            self._create_validator(
                "validator5",
                issuer="http://other.issuer",
                secret_key="bad key 012345678901234567890123456789",
            ) as validator5,
            self._create_validator(
                "validator6",
                audience="bad audience",
                secret_key="bad key 012345678901234567890123456789",
            ) as validator6,
            self._create_validator(
                "validator7",
                issuer="http://other.issuer",
                audience="bad audience",
                secret_key="bad key 012345678901234567890123456789",
            ) as validator7,
        ):
            validator1.next_validator_id = validator2
            validator2.next_validator_id = validator3
            validator3.next_validator_id = validator4
            validator4.next_validator_id = validator5
            validator5.next_validator_id = validator6
            validator6.next_validator_id = validator7

            authorization = "Bearer " + self._create_token()
            with self._mock_request(authorization=authorization):
                with self.assertRaises(
                    UnauthorizedCompositeJwtError
                ) as composite_error:
                    self.env["ir.http"]._auth_method_jwt_validator()
                self.assertEqual(
                    str(composite_error.exception),
                    "401 Unauthorized: "
                    "Multiple errors occurred during JWT chain validation:\n"
                    "validator: 401 Unauthorized: "
                    "The server could not verify that you are authorized to "
                    "access the URL requested. You either supplied the wrong "
                    "credentials (e.g. a bad password), or your browser doesn't "
                    "understand how to supply the credentials required.\n"
                    "validator2: 401 Unauthorized: "
                    "The server could not verify that you are authorized to "
                    "access the URL requested. You either supplied the wrong "
                    "credentials (e.g. a bad password), or your browser doesn't "
                    "understand how to supply the credentials required.\n"
                    "validator3: 401 Unauthorized: "
                    "The server could not verify that you are authorized to "
                    "access the URL requested. You either supplied the wrong "
                    "credentials (e.g. a bad password), or your browser doesn't "
                    "understand how to supply the credentials required.\n"
                    "validator4: 401 Unauthorized: "
                    "The server could not verify that you are authorized to "
                    "access the URL requested. You either supplied the wrong "
                    "credentials (e.g. a bad password), or your browser doesn't "
                    "understand how to supply the credentials required.\n"
                    "validator5: 401 Unauthorized: "
                    "The server could not verify that you are authorized to "
                    "access the URL requested. You either supplied the wrong "
                    "credentials (e.g. a bad password), or your browser doesn't "
                    "understand how to supply the credentials required.\n"
                    "validator6: 401 Unauthorized: "
                    "The server could not verify that you are authorized to "
                    "access the URL requested. You either supplied the wrong "
                    "credentials (e.g. a bad password), or your browser doesn't "
                    "understand how to supply the credentials required.\n"
                    "validator7: 401 Unauthorized: "
                    "The server could not verify that you are authorized to "
                    "access the URL requested. You either supplied the wrong "
                    "credentials (e.g. a bad password), or your browser doesn't "
                    "understand how to supply the credentials required.",
                )

    def test_invalid_validation_chain(self):
        with (
            self._create_validator("validator") as validator1,
            self._create_validator("validator2") as validator2,
            self._create_validator("validator3") as validator3,
        ):
            validator1.next_validator_id = validator2
            validator2.next_validator_id = validator3
            with self.assertRaises(ValidationError) as error:
                validator3.next_validator_id = validator1
            self.assertEqual(
                str(error.exception),
                "Validators mustn't make a closed chain: "
                "validator3 -> validator -> validator2 -> validator3.",
            )

    def test_invalid_validation_auto_chain(self):
        with self._create_validator("validator") as validator:
            with self.assertRaises(ValidationError) as error:
                validator.next_validator_id = validator
            self.assertEqual(
                str(error.exception),
                "Validators mustn't make a closed chain: validator -> validator.",
            )

    def test_partner_id_strategy_email_found(self):
        partner = self.env["res.partner"].search([("email", "!=", False)], limit=1)
        if not partner:
            partner = self.env["res.partner"].create(
                {"name": "Test Partner", "email": "testpartner@example.com"}
            )
        with self._create_validator("validator6"):
            authorization = "Bearer " + self._create_token(email=partner.email)
            with self._mock_request(authorization=authorization) as request:
                self.env["ir.http"]._auth_method_jwt_validator6()
                self.assertEqual(request.jwt_partner_id, partner.id)

    def test_partner_id_strategy_email_not_found(self):
        with self._create_validator("validator6"):
            authorization = "Bearer " + self._create_token(
                email="notanemail@example.com"
            )
            with self._mock_request(authorization=authorization) as request:
                self.env["ir.http"]._auth_method_jwt_validator6()
                self.assertFalse(request.jwt_partner_id)

    def test_partner_id_strategy_email_not_found_partner_required(self):
        with self._create_validator("validator6", partner_id_required=True):
            authorization = "Bearer " + self._create_token(
                email="notanemail@example.com"
            )
            with (
                self._mock_request(authorization=authorization),
                self.assertRaises(UnauthorizedPartnerNotFound),
            ):
                self.env["ir.http"]._auth_method_jwt_validator6()

    def test_get_validator(self):
        AuthJwtValidator = self.env["auth.jwt.validator"]
        AuthJwtValidator.search([]).unlink()
        with (
            self.assertRaises(JwtValidatorNotFound),
            mute_logger("odoo.addons.auth_jwt.models.auth_jwt_validator"),
        ):
            AuthJwtValidator._get_validator_by_name(None)
        with (
            self.assertRaises(JwtValidatorNotFound),
            mute_logger("odoo.addons.auth_jwt.models.auth_jwt_validator"),
        ):
            AuthJwtValidator._get_validator_by_name("notavalidator")
        with self._create_validator(name="validator1") as validator1:
            with (
                self.assertRaises(JwtValidatorNotFound),
                mute_logger("odoo.addons.auth_jwt.models.auth_jwt_validator"),
            ):
                AuthJwtValidator._get_validator_by_name("notavalidator")
            self.assertEqual(AuthJwtValidator._get_validator_by_name(None), validator1)
            self.assertEqual(
                AuthJwtValidator._get_validator_by_name("validator1"), validator1
            )
            # create a second validator
            with self._create_validator(name="validator2") as validator2:
                with (
                    self.assertRaises(AmbiguousJwtValidator),
                    mute_logger("odoo.addons.auth_jwt.models.auth_jwt_validator"),
                ):
                    AuthJwtValidator._get_validator_by_name(None)
                self.assertEqual(
                    AuthJwtValidator._get_validator_by_name("validator2"), validator2
                )

    def test_bad_tokens(self):
        with self._create_validator("validator") as validator:
            token = self._create_token(key="badsecret 012345678901234567890123456789")
            with self.assertRaises(UnauthorizedInvalidToken):
                validator._decode(token)
            token = self._create_token(audience="badaudience")
            with self.assertRaises(UnauthorizedInvalidToken):
                validator._decode(token)
            token = self._create_token(issuer="badissuer")
            with self.assertRaises(UnauthorizedInvalidToken):
                validator._decode(token)
            token = self._create_token(exp_delta=-100)
            with self.assertRaises(UnauthorizedInvalidToken):
                validator._decode(token)

    def test_multiple_aud(self):
        with self._create_validator("validator", audience="a1,a2") as validator:
            token = self._create_token(audience="a1")
            validator._decode(token)
            token = self._create_token(audience="a2")
            validator._decode(token)
            token = self._create_token(audience="a3")
            with self.assertRaises(UnauthorizedInvalidToken):
                validator._decode(token)

    def test_nbf(self):
        with self._create_validator("validator") as validator:
            token = self._create_token(nbf=time.time() - 60)
            validator._decode(token)
            token = self._create_token(nbf=time.time() + 60)
            with self.assertRaises(UnauthorizedInvalidToken):
                validator._decode(token)

    def test_auth_method_registration_on_create(self):
        IrHttp = self.env["ir.http"]
        self.assertFalse(hasattr(IrHttp.__class__, "_auth_method_jwt_validator1"))
        self.assertFalse(
            hasattr(IrHttp.__class__, "_auth_method_public_or_jwt_validator1")
        )
        with self._create_validator("validator1"):
            self.assertTrue(hasattr(IrHttp.__class__, "_auth_method_jwt_validator1"))
            self.assertTrue(
                hasattr(IrHttp.__class__, "_auth_method_public_or_jwt_validator1")
            )

    def test_auth_method_unregistration_on_unlink(self):
        IrHttp = self.env["ir.http"]
        with self._create_validator("validator1"):
            self.assertTrue(hasattr(IrHttp.__class__, "_auth_method_jwt_validator1"))
            self.assertTrue(
                hasattr(IrHttp.__class__, "_auth_method_public_or_jwt_validator1")
            )
        self.assertFalse(hasattr(IrHttp.__class__, "_auth_method_jwt_validator1"))
        self.assertFalse(
            hasattr(IrHttp.__class__, "_auth_method_public_or_jwt_validator1")
        )

    def test_auth_method_registration_on_rename(self):
        IrHttp = self.env["ir.http"]
        with self._create_validator("validator1") as validator:
            self.assertTrue(hasattr(IrHttp.__class__, "_auth_method_jwt_validator1"))
            self.assertTrue(
                hasattr(IrHttp.__class__, "_auth_method_public_or_jwt_validator1")
            )
            validator.name = "validator2"
            self.assertFalse(hasattr(IrHttp.__class__, "_auth_method_jwt_validator1"))
            self.assertFalse(
                hasattr(IrHttp.__class__, "_auth_method_public_or_jwt_validator1")
            )
            self.assertTrue(hasattr(IrHttp.__class__, "_auth_method_jwt_validator2"))
            self.assertTrue(
                hasattr(IrHttp.__class__, "_auth_method_public_or_jwt_validator2")
            )

    def test_name_check(self):
        with (
            self.assertRaises(ValidationError),
            self._create_validator(name="not an identifier"),
        ):
            pass

    def test_public_or_jwt_valid_token(self):
        with self._create_validator("validator"):
            authorization = "Bearer " + self._create_token()
            with self._mock_request(authorization=authorization) as request:
                self.env["ir.http"]._auth_method_public_or_jwt_validator()
                assert request.jwt_payload["aud"] == "me"

    def test_decode_public_key(self):
        with self._create_validator("pub_validator") as validator:
            validator.write(
                {
                    "signature_type": "public_key",
                    "public_key_jwk_uri": "http://example.com/jwks",
                    "public_key_algorithm": "RS256",
                }
            )
            token = self._create_token()
            with (
                patch.object(type(validator), "_get_key", return_value="secret"),
                self.assertRaises(UnauthorizedInvalidToken),
            ):
                validator._decode(token)

    def test_partner_id_strategy_email_missing_claim(self):
        with self._create_validator("validator_no_email"):
            token = self._create_token()
            with self._mock_request(authorization="Bearer " + token) as request:
                self.env["ir.http"]._auth_method_jwt_validator_no_email()
                self.assertFalse(request.jwt_partner_id)

    def test_partner_id_strategy_email_ambiguous(self):
        self.env["res.partner"].create({"name": "P1", "email": "dup@example.com"})
        self.env["res.partner"].create({"name": "P2", "email": "dup@example.com"})
        with self._create_validator("validator_dup"):
            token = self._create_token(email="dup@example.com")
            with self._mock_request(authorization="Bearer " + token) as request:
                self.env["ir.http"]._auth_method_jwt_validator_dup()
                self.assertFalse(request.jwt_partner_id)

    def test_unregister_auth_method_attribute_error(self):
        with self._create_validator("val_attr") as validator:
            if hasattr(self.env["ir.http"].__class__, "_auth_method_jwt_val_attr"):
                delattr(self.env["ir.http"].__class__, "_auth_method_jwt_val_attr")
            validator._unregister_auth_method()

    def test_get_jwt_cookie_secret_error(self):
        with (
            self._create_validator("validator_no_secret") as validator,
            patch.object(
                type(self.env["ir.config_parameter"]), "get_str", return_value=""
            ),
            self.assertRaises(ConfigurationError),
            mute_logger("odoo.addons.auth_jwt.models.auth_jwt_validator"),
        ):
            validator._get_jwt_cookie_secret()

    def test_next_validator_domain(self):
        # the client evaluates the domain with the id of the record: it must
        # reach it as a string, not be computed when the class is defined
        Validator = self.env["auth.jwt.validator"]
        domain = Validator.fields_get(["next_validator_id"])["next_validator_id"][
            "domain"
        ]
        self.assertIsInstance(domain, str)
        with (
            self._create_validator("validator") as validator,
            self._create_validator("other") as other,
        ):
            domain = safe_eval(domain, {"id": validator.id})
            found = Validator.search([("id", "in", (validator | other).ids), *domain])
            self.assertEqual(found, other)
