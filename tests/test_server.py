import base64
import http.client
import json
import os
import struct
import tempfile
import threading
import unittest
import urllib.parse
import zlib
from pathlib import Path
from contextlib import closing
from unittest.mock import patch

import server


class AccountFlowTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.original_db_path = server.DB_PATH
        self.original_send_email = server.send_verification_email
        self.original_email_settings = server._email_settings
        self.original_app_base_url = os.environ.get("APP_BASE_URL")
        self.sent_codes = []
        server.RATE_LIMITS.clear()
        server.DB_PATH = Path(self.temp_dir.name) / "closeback.sqlite3"
        server.send_verification_email = (
            lambda email, name, code: self.sent_codes.append(code)
        )
        server._email_settings = lambda: {"configured": True}
        server.initialize_database()
        self.httpd = server.ClosebackServer(
            ("127.0.0.1", 0), server.ClosebackHandler
        )
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.httpd.server_address[1]
        os.environ["APP_BASE_URL"] = f"http://127.0.0.1:{self.port}"

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)
        server.DB_PATH = self.original_db_path
        server.send_verification_email = self.original_send_email
        server._email_settings = self.original_email_settings
        server.RATE_LIMITS.clear()
        if self.original_app_base_url is None:
            os.environ.pop("APP_BASE_URL", None)
        else:
            os.environ["APP_BASE_URL"] = self.original_app_base_url
        self.temp_dir.cleanup()

    def request(self, method, path, payload=None, cookie=None, origin=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        headers = {}
        body = None
        if payload is not None:
            body = json.dumps(payload)
            headers["Content-Type"] = "application/json"
        if cookie:
            headers["Cookie"] = cookie
        if method in {"POST", "DELETE"}:
            headers["Origin"] = origin or os.environ["APP_BASE_URL"]
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        data = json.loads(response.read().decode("utf-8"))
        result = response.status, data, response.getheader("Set-Cookie")
        connection.close()
        return result

    def request_text(self, path):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        connection.request("GET", path)
        response = connection.getresponse()
        result = response.status, response.read().decode("utf-8")
        connection.close()
        return result

    def request_headers(self, path):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        connection.request("GET", path)
        response = connection.getresponse()
        headers = dict(response.getheaders())
        response.read()
        connection.close()
        return response.status, headers

    def request_bytes(self, path, cookie=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        headers = {"Cookie": cookie} if cookie else {}
        connection.request("GET", path, headers=headers)
        response = connection.getresponse()
        result = (
            response.status,
            response.getheader("Content-Type"),
            response.read(),
        )
        connection.close()
        return result

    def request_form(self, path, payload):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        body = urllib.parse.urlencode(payload)
        connection.request(
            "POST",
            path,
            body=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        response = connection.getresponse()
        data = json.loads(response.read().decode("utf-8"))
        result = response.status, data
        connection.close()
        return result

    def create_session(self, email="test@example.com", name="Test gebruiker"):
        self.request(
            "POST",
            "/api/register",
            {
                "name": name,
                "email": email,
                "password": "valid-test-password",
            },
        )
        if server._is_admin(email):
            self.request(
                "POST",
                "/api/verify",
                {"email": email, "code": self.sent_codes[-1]},
            )
        status, response, cookie = self.request(
            "POST",
            "/api/login",
            {"email": email, "password": "valid-test-password"},
        )
        self.assertEqual(status, 200)
        return cookie.split(";", 1)[0], response["user"]

    def test_registration_creates_account_and_logs_in_without_email_verification(self):
        with patch.object(server, "_email_settings", return_value=None):
            status, response, cookie = self.request(
                "POST",
                "/api/register",
                {
                    "name": "Test gebruiker",
                    "email": "test@example.com",
                    "password": "valid-test-password",
                },
            )
        self.assertEqual(status, 201)
        self.assertEqual(len(self.sent_codes), 0)
        self.assertEqual(response["user"]["email"], "test@example.com")
        self.assertFalse(response["user"]["is_admin"])
        self.assertIn("HttpOnly", cookie)
        self.assertIn("Max-Age=2592000", cookie)
        cookie_value = cookie.split(";", 1)[0]

        status, response, _ = self.request("GET", "/api/me", cookie=cookie_value)
        self.assertEqual(status, 200)
        self.assertEqual(response["user"]["email"], "test@example.com")

        server.initialize_database()
        status, response, _ = self.request("GET", "/api/me", cookie=cookie_value)
        self.assertEqual(status, 200)
        self.assertEqual(response["user"]["email"], "test@example.com")

        status, response, _ = self.request(
            "POST",
            "/api/login",
            {"email": "test@example.com", "password": "incorrect-password"},
        )
        self.assertEqual(status, 401)
        self.assertEqual(response["code"], "invalid_credentials")

        status, response, _ = self.request(
            "POST",
            "/api/login",
            {"email": "test@example.com", "password": "valid-test-password"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(response["user"]["name"], "Test gebruiker")
        self.assertEqual(response["user"]["plan_id"], "free")
        self.assertFalse(response["user"]["is_admin"])
        self.assertEqual(response["user"]["monthly_limit"], 5)
        self.assertEqual(response["user"]["monthly_used"], 0)

        status, _, _ = self.request("POST", "/api/logout", cookie=cookie_value)
        self.assertEqual(status, 200)
        status, _, _ = self.request("GET", "/api/me", cookie=cookie_value)
        self.assertEqual(status, 401)

    def test_profile_email_change_requires_password_and_invalidates_other_sessions(self):
        cookie, _ = self.create_session(email="profile@example.com")
        status, _, other_cookie = self.request(
            "POST",
            "/api/login",
            {"email": "profile@example.com", "password": "valid-test-password"},
        )
        self.assertEqual(status, 200)
        other_cookie = other_cookie.split(";", 1)[0]

        status, response, _ = self.request(
            "POST",
            "/api/profile/update-email",
            {
                "email": "new-profile@example.com",
                "current_password": "wrong-password",
            },
            cookie,
        )
        self.assertEqual(status, 401)
        self.assertEqual(response["code"], "invalid_credentials")

        status, response, _ = self.request(
            "POST",
            "/api/profile/update-email",
            {
                "email": "new-profile@example.com",
                "current_password": "valid-test-password",
            },
            cookie,
        )
        self.assertEqual(status, 200)
        self.assertEqual(response["user"]["email"], "new-profile@example.com")
        status, response, _ = self.request("GET", "/api/me", cookie=cookie)
        self.assertEqual(status, 200)
        self.assertEqual(response["user"]["email"], "new-profile@example.com")
        status, _, _ = self.request("GET", "/api/me", cookie=other_cookie)
        self.assertEqual(status, 401)

        status, _, _ = self.request(
            "POST",
            "/api/login",
            {"email": "new-profile@example.com", "password": "valid-test-password"},
        )
        self.assertEqual(status, 200)

    def test_profile_password_change_invalidates_other_sessions(self):
        cookie, _ = self.create_session(email="password@example.com")
        status, _, other_cookie = self.request(
            "POST",
            "/api/login",
            {"email": "password@example.com", "password": "valid-test-password"},
        )
        self.assertEqual(status, 200)
        other_cookie = other_cookie.split(";", 1)[0]

        status, response, _ = self.request(
            "POST",
            "/api/profile/update-password",
            {
                "current_password": "valid-test-password",
                "new_password": "new-valid-password",
            },
            cookie,
        )
        self.assertEqual(status, 200)
        self.assertIn("Wachtwoord bijgewerkt", response["message"])
        status, _, _ = self.request("GET", "/api/me", cookie=cookie)
        self.assertEqual(status, 200)
        status, _, _ = self.request("GET", "/api/me", cookie=other_cookie)
        self.assertEqual(status, 401)
        status, _, _ = self.request(
            "POST",
            "/api/login",
            {"email": "password@example.com", "password": "valid-test-password"},
        )
        self.assertEqual(status, 401)
        status, _, _ = self.request(
            "POST",
            "/api/login",
            {"email": "password@example.com", "password": "new-valid-password"},
        )
        self.assertEqual(status, 200)

    def test_invoices_are_saved_per_user_with_server_calculated_vat(self):
        cookie, _ = self.create_session(email="invoice@example.com")
        status, response, _ = self.request(
            "POST",
            "/api/invoice-profile",
            {
                "business_name": "Voorbeeldbedrijf",
                "business_address": "Straat 1, 1234 AB Utrecht",
                "business_email": "facturen@example.com",
                "vat_number": "NL123456789B01",
                "kvk_number": "12345678",
                "iban": "NL00BANK0123456789",
            },
            cookie,
        )
        self.assertEqual(status, 200)
        self.assertEqual(response["profile"]["business_name"], "Voorbeeldbedrijf")
        status, response, _ = self.request(
            "GET", "/api/invoice-profile", cookie=cookie
        )
        self.assertEqual(status, 200)
        self.assertEqual(response["profile"]["vat_number"], "NL123456789B01")

        status, response, _ = self.request(
            "POST",
            "/api/invoices",
            {
                "customer_name": "Klant BV",
                "customer_email": "klant@example.com",
                "customer_address": "Klantstraat 2",
                "items": [
                    {
                        "description": "Werkzaamheden",
                        "quantity": "2",
                        "unit_price": "10.00",
                        "vat_rate": "21",
                    },
                    {
                        "description": "Materiaal",
                        "quantity": "1",
                        "unit_price": "5.00",
                        "vat_rate": "9",
                    },
                ],
            },
            cookie,
        )
        self.assertEqual(status, 201)
        invoice = response["invoice"]
        self.assertEqual(invoice["invoice_number"][-4:], "0001")
        self.assertEqual(invoice["subtotal_cents"], 2500)
        self.assertEqual(invoice["vat_cents"], 465)
        self.assertEqual(invoice["total_cents"], 2965)
        self.assertEqual(invoice["seller"]["business_name"], "Voorbeeldbedrijf")

        status, response, _ = self.request(
            "GET", f"/api/invoices/{invoice['id']}", cookie=cookie
        )
        self.assertEqual(status, 200)
        self.assertEqual(response["invoice"]["invoice_number"], invoice["invoice_number"])

        status, response, _ = self.request("GET", "/api/invoices", cookie=cookie)
        self.assertEqual(status, 200)
        self.assertEqual(len(response["invoices"]), 1)

        status, response, _ = self.request(
            "POST",
            "/api/invoices/status",
            {"invoice_id": invoice["id"], "status": "sent"},
            cookie,
        )
        self.assertEqual(status, 200)
        self.assertEqual(response["invoice"]["status"], "sent")
        status, response, _ = self.request(
            "POST",
            "/api/invoices/status",
            {"invoice_id": invoice["id"], "status": "paid"},
            cookie,
        )
        self.assertEqual(status, 200)
        self.assertEqual(response["invoice"]["status"], "paid")
        status, response, _ = self.request(
            "POST",
            "/api/invoices/status",
            {"invoice_id": invoice["id"], "status": "canceled"},
            cookie,
        )
        self.assertEqual(status, 409)
        self.assertEqual(response["code"], "invoice_final")

        long_invoice = {
            "customer_name": "Grote factuur",
            "items": [
                {
                    "description": "€" * 200,
                    "quantity": "1",
                    "unit_price": "1.00",
                    "vat_rate": "21",
                }
                for _ in range(20)
            ],
        }
        self.assertGreater(len(json.dumps(long_invoice).encode("utf-8")), 8192)
        status, response, _ = self.request(
            "POST", "/api/invoices", long_invoice, cookie
        )
        self.assertEqual(status, 201)
        self.assertEqual(len(response["invoice"]["items"]), 20)

        other_cookie, _ = self.create_session(email="other-invoice@example.com")
        status, response, _ = self.request(
            "GET", f"/api/invoices/{invoice['id']}", cookie=other_cookie
        )
        self.assertEqual(status, 404)
        status, response, _ = self.request(
            "GET", "/api/invoices", cookie=other_cookie
        )
        self.assertEqual(status, 200)
        self.assertEqual(response["invoices"], [])
        status, response, _ = self.request(
            "GET", "/api/invoice-profile", cookie=other_cookie
        )
        self.assertEqual(status, 200)
        self.assertEqual(response["profile"]["business_name"], "")

    def test_invoice_ai_assistant_prefills_only_explicit_values(self):
        response_body = {
            "output_text": json.dumps(
                {
                    "customer_name": "Klant BV",
                    "customer_email": "",
                    "customer_address": "",
                    "due_date": "",
                    "items": [
                        {
                            "description": "Onderhoud",
                            "quantity": 2,
                            "unit_price": 45,
                            "vat_rate": 21,
                        },
                        {
                            "description": "Materiaalkosten",
                            "quantity": 1,
                            "unit_price": None,
                            "vat_rate": None,
                        },
                    ],
                }
            )
        }

        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return json.dumps(response_body).encode("utf-8")

        description = "Klant BV: onderhoud, 2 uur à 45 euro en materiaalkosten."
        with patch.dict(os.environ, {"OPENAI_API_KEY": "test-key"}), patch.object(
            server.urllib.request, "urlopen", return_value=FakeResponse()
        ) as urlopen:
            draft = server._openai_invoice_draft(description)

        self.assertEqual(draft["customer_name"], "Klant BV")
        self.assertEqual(draft["items"][0]["quantity"], "2")
        self.assertEqual(draft["items"][0]["unit_price"], "45.00")
        self.assertEqual(draft["items"][0]["vat_rate"], "21")
        self.assertEqual(draft["items"][1]["unit_price"], "")
        self.assertEqual(draft["items"][1]["vat_rate"], "")
        request_body = json.loads(urlopen.call_args.args[0].data)
        self.assertEqual(
            json.loads(request_body["input"]), {"beschrijving": description}
        )

    def test_invoice_ai_endpoint_requires_login_and_returns_reviewable_draft(self):
        cookie, _ = self.create_session(email="invoice-ai@example.com")
        payload = {"description": "Factuur aan Alex voor fietsreparatie."}
        draft = {
            "customer_name": "Alex",
            "customer_email": "",
            "customer_address": "",
            "due_date": "",
            "items": [],
        }
        with patch.object(server, "_openai_invoice_draft", return_value=draft) as ai:
            status, response, _ = self.request(
                "POST", "/api/invoices/assist", payload, cookie
            )
            self.assertEqual(status, 200)
            self.assertEqual(response["draft"], draft)
            ai.assert_called_once_with(payload["description"])

            status, response, _ = self.request(
                "POST", "/api/invoices/assist", payload
            )
        self.assertEqual(status, 401)
        self.assertEqual(response["code"], "not_authenticated")
        ai.assert_called_once()

        with patch.dict(os.environ, {"OPENAI_API_KEY": ""}):
            status, response, _ = self.request(
                "POST", "/api/invoices/assist", payload, cookie
            )
        self.assertEqual(status, 503)
        self.assertEqual(response["code"], "invoice_ai_unavailable")

    def test_security_headers_and_cross_site_posts_are_enforced(self):
        cookie, _ = self.create_session(email="security@example.com")
        status, headers = self.request_headers("/berichten")
        self.assertEqual(status, 200)
        self.assertEqual(headers["X-Frame-Options"], "DENY")
        self.assertIn("Content-Security-Policy", headers)
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")

        status, response, _ = self.request(
            "POST",
            "/api/logout",
            {},
            cookie,
            origin="https://attacker.example",
        )
        self.assertEqual(status, 403)
        self.assertEqual(response["code"], "cross_site_request")
        status, response, _ = self.request("GET", "/api/me", cookie=cookie)
        self.assertEqual(status, 200)

        rate_key = f"test-rate-limit:{self.port}"
        server._enforce_rate_limit(rate_key, 1, 60)
        with self.assertRaises(server.ApiError) as raised:
            server._enforce_rate_limit(rate_key, 1, 60)
        self.assertEqual(raised.exception.status, 429)
        server.RATE_LIMITS.pop(rate_key, None)

    def test_invoice_logo_is_validated_and_kept_in_the_invoice_snapshot(self):
        cookie, _ = self.create_session(email="invoice-logo@example.com")

        def png_chunk(chunk_type, data):
            body = chunk_type + data
            return (
                struct.pack(">I", len(data))
                + body
                + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)
            )

        png = (
            b"\x89PNG\r\n\x1a\n"
            + png_chunk(
                b"IHDR",
                struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0),
            )
            + png_chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00\x00"))
            + png_chunk(b"IEND", b"")
        )
        logo_data = "data:image/png;base64," + base64.b64encode(png).decode()
        profile = {
            "business_name": "Logo Bedrijf",
            "business_address": "Logoweg 1, Utrecht",
            "logo_data": logo_data,
        }
        status, response, _ = self.request(
            "POST", "/api/invoice-profile", profile, cookie
        )
        self.assertEqual(status, 200)
        self.assertEqual(response["profile"]["logo_data"], logo_data)

        status, response, _ = self.request(
            "POST",
            "/api/invoices",
            {
                "customer_name": "Voorbeeldklant",
                "items": [
                    {
                        "description": "Advies",
                        "quantity": "1",
                        "unit_price": "10.00",
                        "vat_rate": "21",
                    }
                ],
            },
            cookie,
        )
        self.assertEqual(status, 201)
        invoice_id = response["invoice"]["id"]
        self.assertEqual(response["invoice"]["seller"]["logo_data"], logo_data)

        profile["logo_data"] = ""
        status, response, _ = self.request(
            "POST", "/api/invoice-profile", profile, cookie
        )
        self.assertEqual(status, 200)
        self.assertEqual(response["profile"]["logo_data"], "")

        status, response, _ = self.request(
            "GET", f"/api/invoices/{invoice_id}", cookie=cookie
        )
        self.assertEqual(status, 200)
        self.assertEqual(response["invoice"]["seller"]["logo_data"], logo_data)

        profile["logo_data"] = "data:image/svg+xml;base64,PHN2Zy8+"
        status, response, _ = self.request(
            "POST", "/api/invoice-profile", profile, cookie
        )
        self.assertEqual(status, 400)
        self.assertEqual(response["code"], "invalid_invoice_logo")

    def test_connectback_supports_avatars_and_uploads_over_one_megabyte(self):
        with patch.dict(
            os.environ,
            {
                "CLOSEBACK_ADMIN_EMAIL": "admin@example.com",
                "CLOSEBACK_ALLOW_UNVERIFIED_ADMIN": "",
            },
        ):
            admin_cookie, _ = self.create_session(email="admin@example.com")
            member_cookie, member = self.create_session(
                email="connectback-member@example.com",
                name="Robin Ondernemer",
            )
            status, _, _ = self.request(
                "POST",
                "/api/admin/grant-plan",
                {"user_id": member["id"], "plan_id": "pro"},
                admin_cookie,
            )
            self.assertEqual(status, 200)

            def png_chunk(chunk_type, data):
                body = chunk_type + data
                return (
                    struct.pack(">I", len(data))
                    + body
                    + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)
                )

            large_png = (
                b"\x89PNG\r\n\x1a\n"
                + png_chunk(
                    b"IHDR",
                    struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0),
                )
                + png_chunk(b"tEXt", b"Description\x00" + b"x" * (1024 * 1024 + 128))
                + png_chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00\x00"))
                + png_chunk(b"IEND", b"")
            )
            self.assertGreater(len(large_png), 1024 * 1024)
            image_data = "data:image/png;base64," + base64.b64encode(
                large_png
            ).decode("ascii")

            status, response, _ = self.request(
                "POST",
                "/api/community/profile",
                {"avatar_data": image_data, "industry": "Ondernemerschap"},
                member_cookie,
            )
            self.assertEqual(status, 200)
            avatar_url = response["profile"]["avatar_url"]
            self.assertEqual(
                avatar_url, f"/api/community/users/{member['id']}/avatar"
            )

            status, _, _ = self.request_bytes(avatar_url)
            self.assertEqual(status, 401)
            status, content_type, avatar = self.request_bytes(
                avatar_url, member_cookie
            )
            self.assertEqual(status, 200)
            self.assertEqual(content_type, "image/png")
            self.assertEqual(avatar, large_png)

            status, response, _ = self.request(
                "POST",
                "/api/invoice-profile",
                {
                    "business_name": "Onderneming met groter logo",
                    "business_address": "Bedrijfsstraat 1, Utrecht",
                    "logo_data": image_data,
                },
                member_cookie,
            )
            self.assertEqual(status, 200)
            self.assertEqual(response["profile"]["logo_data"], image_data)

            status, response, _ = self.request(
                "POST",
                "/api/community/posts",
                {"body": "Een afbeelding groter dan 1 MB.", "image_data": image_data},
                member_cookie,
            )
            self.assertEqual(status, 201)
            status, response, _ = self.request(
                "GET", "/api/community/feed", cookie=member_cookie
            )
            self.assertEqual(status, 200)
            self.assertEqual(
                response["posts"][0]["author"]["avatar_url"], avatar_url
            )

    def test_paid_members_can_post_images_and_members_can_like_and_comment(self):
        with patch.dict(
            os.environ,
            {
                "CLOSEBACK_ADMIN_EMAIL": "admin@example.com",
                "CLOSEBACK_ALLOW_UNVERIFIED_ADMIN": "",
            },
        ):
            admin_cookie, _ = self.create_session(
                email="admin@example.com", name="Beheerder"
            )
            paid_cookie, paid_user = self.create_session(
                email="makelaar@example.com", name="Sam Makelaar"
            )
            reader_cookie, reader_user = self.create_session(
                email="ondernemer@example.com", name="Alex Ondernemer"
            )

            status, response, _ = self.request("GET", "/api/community/feed")
            self.assertEqual(status, 401)

            status, response, _ = self.request(
                "GET", "/api/community/feed", cookie=reader_cookie
            )
            self.assertEqual(status, 403)
            self.assertEqual(response["code"], "connect_subscription_required")

            status, response, _ = self.request(
                "POST",
                "/api/community/posts",
                {"body": "Een update van mijn makelaarskantoor."},
                reader_cookie,
            )
            self.assertEqual(status, 403)
            self.assertEqual(response["code"], "connect_subscription_required")

            status, response, _ = self.request(
                "POST",
                "/api/admin/grant-plan",
                {"user_id": paid_user["id"], "plan_id": "pro"},
                admin_cookie,
            )
            self.assertEqual(status, 200)

            status, response, _ = self.request(
                "POST",
                "/api/community/profile",
                {
                    "business_name": "Sam Makelaardij",
                    "role_title": "Aankoopmakelaar",
                    "employer": "Sam Makelaardij",
                    "industry": "Vastgoed",
                    "location": "Utrecht",
                    "bio": "Woningverkoop en aankoopbegeleiding.",
                    "website": "https://makelaar.example",
                },
                paid_cookie,
            )
            self.assertEqual(status, 200)

            def png_chunk(chunk_type, data):
                body = chunk_type + data
                return (
                    struct.pack(">I", len(data))
                    + body
                    + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)
                )

            png = (
                b"\x89PNG\r\n\x1a\n"
                + png_chunk(
                    b"IHDR",
                    struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0),
                )
                + png_chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00\x00"))
                + png_chunk(b"IEND", b"")
            )
            image_data = "data:image/png;base64," + base64.b64encode(png).decode()
            status, response, _ = self.request(
                "POST",
                "/api/community/posts",
                {
                    "body": "Nieuwe woning beschikbaar in Utrecht.",
                    "image_data": image_data,
                },
                paid_cookie,
            )
            self.assertEqual(status, 201)
            post_id = response["post_id"]

            status, response, _ = self.request(
                "POST",
                "/api/admin/grant-plan",
                {"user_id": paid_user["id"], "plan_id": "unlimited"},
                admin_cookie,
            )
            self.assertEqual(status, 200)
            status, response, _ = self.request(
                "POST",
                "/api/community/posts",
                {"body": "Een tweede update met Unlimited."},
                paid_cookie,
            )
            self.assertEqual(status, 201)

            status, content_type, _ = self.request_bytes(
                f"/api/community/posts/{post_id}/image"
            )
            self.assertEqual(status, 401)
            status, _, _ = self.request_bytes(
                f"/api/community/posts/{post_id}/image", reader_cookie
            )
            self.assertEqual(status, 403)
            status, response, _ = self.request(
                "POST",
                "/api/admin/grant-plan",
                {"user_id": reader_user["id"], "plan_id": "pro"},
                admin_cookie,
            )
            self.assertEqual(status, 200)
            status, content_type, image_response = self.request_bytes(
                f"/api/community/posts/{post_id}/image", reader_cookie
            )
            self.assertEqual(status, 200)
            self.assertEqual(content_type, "image/png")
            self.assertEqual(image_response, png)

            status, response, _ = self.request(
                "POST", f"/api/community/posts/{post_id}/like", {}, reader_cookie
            )
            self.assertEqual(status, 200)
            self.assertTrue(response["liked"])
            self.assertEqual(response["likes_count"], 1)

            status, response, _ = self.request(
                "POST",
                f"/api/community/posts/{post_id}/comments",
                {"body": "Ik stuur je graag een bericht."},
                reader_cookie,
            )
            self.assertEqual(status, 201)

            status, response, _ = self.request(
                "GET", "/api/community/feed", cookie=reader_cookie
            )
            self.assertEqual(status, 200)
            post = next(item for item in response["posts"] if item["id"] == post_id)
            self.assertEqual(post["author"]["name"], "Sam Makelaar")
            self.assertEqual(post["author"]["business_name"], "Sam Makelaardij")
            self.assertEqual(post["author"]["role_title"], "Aankoopmakelaar")
            self.assertEqual(post["author"]["employer"], "Sam Makelaardij")
            self.assertTrue(post["liked_by_me"])
            self.assertEqual(post["comments"][0]["body"], "Ik stuur je graag een bericht.")

            status, response, _ = self.request(
                "DELETE", f"/api/community/posts/{post_id}", cookie=reader_cookie
            )
            self.assertEqual(status, 403)
            status, response, _ = self.request(
                "DELETE", f"/api/community/posts/{post_id}", cookie=paid_cookie
            )
            self.assertEqual(status, 200)

    def test_admin_can_assign_roles_and_block_accounts_reversibly(self):
        with patch.dict(
            os.environ,
            {
                "CLOSEBACK_ADMIN_EMAIL": "admin@example.com",
                "CLOSEBACK_ALLOW_UNVERIFIED_ADMIN": "",
            },
        ):
            owner_cookie, owner = self.create_session(
                email="admin@example.com", name="Eigenaar"
            )
            member_cookie, member = self.create_session(
                email="moderator@example.com", name="Moderator"
            )
            self.assertTrue(owner["is_owner"])
            self.assertFalse(member["is_owner"])

            status, response, _ = self.request(
                "POST",
                "/api/admin/users/access",
                {"user_id": member["id"], "role": "admin"},
                owner_cookie,
            )
            self.assertEqual(status, 200)
            self.assertEqual(response["role"], "admin")
            status, response, _ = self.request(
                "GET", "/api/admin/users", cookie=member_cookie
            )
            self.assertEqual(status, 403)
            self.assertEqual(response["code"], "owner_required")
            status, response, _ = self.request(
                "GET", "/api/admin/users", cookie=owner_cookie
            )
            self.assertEqual(status, 200)
            status, response, _ = self.request(
                "GET", "/api/admin/overview", cookie=member_cookie
            )
            self.assertEqual(status, 403)
            self.assertEqual(response["code"], "owner_required")
            status, response, _ = self.request("GET", "/api/me", cookie=member_cookie)
            self.assertTrue(response["user"]["is_admin"])
            self.assertFalse(response["user"]["is_owner"])
            status, response, _ = self.request(
                "GET", "/api/admin/overview", cookie=owner_cookie
            )
            self.assertEqual(status, 200)
            self.assertIn("stats", response)

            status, response, _ = self.request(
                "POST",
                "/api/admin/users/access",
                {"user_id": owner["id"], "blocked": True},
                member_cookie,
            )
            self.assertEqual(status, 403)
            self.assertEqual(response["code"], "owner_required")

            status, response, _ = self.request(
                "POST",
                "/api/admin/users/access",
                {
                    "user_id": member["id"],
                    "role": "member",
                    "blocked": True,
                    "block_reason": "Beleidscontrole",
                },
                owner_cookie,
            )
            self.assertEqual(status, 200)
            status, response, _ = self.request(
                "GET", "/api/admin/users", cookie=member_cookie
            )
            self.assertEqual(status, 401)
            status, response, _ = self.request(
                "POST",
                "/api/login",
                {"email": member["email"], "password": "valid-test-password"},
            )
            self.assertEqual(status, 403)
            self.assertEqual(response["code"], "account_blocked")

            status, response, _ = self.request(
                "POST",
                "/api/admin/users/access",
                {
                    "user_id": member["id"],
                    "blocked": False,
                    "role": "member",
                },
                owner_cookie,
            )
            self.assertEqual(status, 200)
            status, _, _ = self.request(
                "POST",
                "/api/login",
                {"email": member["email"], "password": "valid-test-password"},
            )
            self.assertEqual(status, 200)

    def test_admin_overview_includes_recent_message_usage(self):
        with patch.dict(
            os.environ,
            {
                "CLOSEBACK_ADMIN_EMAIL": "admin@example.com",
                "CLOSEBACK_ALLOW_UNVERIFIED_ADMIN": "",
            },
        ):
            owner_cookie, owner = self.create_session(
                email="admin@example.com", name="Eigenaar"
            )
            _, member = self.create_session(
                email="member@example.com", name="Gebruiker"
            )
            current_month = server._month_key()
            previous_month = (
                server._utc_now().replace(day=1) - server.datetime.timedelta(days=1)
            ).strftime(server.MONTHLY_USAGE_FORMAT)

            with closing(server._connect()) as connection:
                with connection:
                    connection.executemany(
                        """
                        INSERT INTO message_usage (user_id, month, used)
                        VALUES (?, ?, ?)
                        """,
                        [
                            (owner["id"], current_month, 4),
                            (member["id"], current_month, 2),
                            (member["id"], previous_month, 3),
                        ],
                    )

            status, response, _ = self.request(
                "GET", "/api/admin/overview", cookie=owner_cookie
            )
            self.assertEqual(status, 200)
            self.assertEqual(response["stats"]["messages_this_month"], 6)
            self.assertEqual(len(response["message_usage"]), 6)
            usage_by_month = {
                item["month"]: item["messages"] for item in response["message_usage"]
            }
            self.assertEqual(usage_by_month[current_month], 6)
            self.assertEqual(usage_by_month[previous_month], 3)
            self.assertEqual(response["message_usage"][-1]["month"], current_month)

    def test_connect_stories_video_discovery_notifications_and_reports(self):
        with patch.dict(
            os.environ,
            {
                "CLOSEBACK_ADMIN_EMAIL": "admin@example.com",
                "CLOSEBACK_ALLOW_UNVERIFIED_ADMIN": "",
            },
        ):
            owner_cookie, _ = self.create_session(
                email="admin@example.com", name="Eigenaar"
            )
            first_cookie, first_user = self.create_session(
                email="first@example.com", name="Eerste ondernemer"
            )
            second_cookie, second_user = self.create_session(
                email="second@example.com", name="Tweede ondernemer"
            )
            for user in (first_user, second_user):
                status, _, _ = self.request(
                    "POST",
                    "/api/admin/grant-plan",
                    {"user_id": user["id"], "plan_id": "pro"},
                    owner_cookie,
                )
                self.assertEqual(status, 200)

            png_data = "data:image/png;base64," + base64.b64encode(
                b"\x89PNG\r\n\x1a\n"
            ).decode("ascii")
            status, response, _ = self.request(
                "POST",
                "/api/community/stories",
                {"body": "Vandaag aan het werk", "media_data": png_data},
                first_cookie,
            )
            self.assertEqual(status, 201)
            status, response, _ = self.request(
                "GET", "/api/community/stories", cookie=first_cookie
            )
            self.assertEqual(status, 200)
            self.assertEqual(len(response["stories"]), 1)
            self.assertGreater(
                response["stories"][0]["expires_at"],
                response["stories"][0]["created_at"],
            )

            video_bytes = b"\x00\x00\x00\x18ftypisom" + b"\x00" * 8
            video_data = "data:video/mp4;base64," + base64.b64encode(
                video_bytes
            ).decode("ascii")
            status, response, _ = self.request(
                "POST",
                "/api/community/posts",
                {"body": "Werkplaatsupdate", "video_data": video_data},
                first_cookie,
            )
            self.assertEqual(status, 201)
            post_id = response["post_id"]
            status, response, _ = self.request(
                "GET", "/api/community/feed", cookie=second_cookie
            )
            self.assertEqual(status, 200)
            self.assertTrue(response["posts"][0]["video_url"])
            status, content_type, response_bytes = self.request_bytes(
                f"/api/community/posts/{post_id}/video", second_cookie
            )
            self.assertEqual(status, 200)
            self.assertEqual(content_type, "video/mp4")
            self.assertEqual(response_bytes, video_bytes)

            status, response, _ = self.request(
                "GET",
                "/api/community/discover?q=Eerste",
                cookie=second_cookie,
            )
            self.assertEqual(status, 200)
            self.assertEqual(response["members"][0]["id"], first_user["id"])
            status, response, _ = self.request(
                "POST",
                f"/api/community/users/{first_user['id']}/follow",
                {},
                second_cookie,
            )
            self.assertEqual(status, 200)
            self.assertTrue(response["following"])
            status, response, _ = self.request(
                "POST",
                f"/api/community/posts/{post_id}/like",
                {},
                second_cookie,
            )
            self.assertEqual(status, 200)
            status, response, _ = self.request(
                "GET",
                "/api/community/notifications",
                cookie=first_cookie,
            )
            self.assertEqual(status, 200)
            self.assertEqual(
                {item["notification_type"] for item in response["notifications"]},
                {"follow", "like"},
            )

            status, response, _ = self.request(
                "POST",
                "/api/community/report",
                {
                    "target_type": "post",
                    "target_id": post_id,
                    "reason": "Ongepaste zakelijke inhoud",
                },
                second_cookie,
            )
            self.assertEqual(status, 201)
            status, response, _ = self.request(
                "GET", "/api/admin/overview", cookie=owner_cookie
            )
            self.assertEqual(status, 200)
            report_id = response["reports"][0]["id"]
            status, _, _ = self.request(
                "POST",
                f"/api/admin/reports/{report_id}",
                {"status": "resolved"},
                owner_cookie,
            )
            self.assertEqual(status, 200)
            status, _, _ = self.request(
                "POST",
                "/api/admin/settings",
                {"settings": {"maintenance_connect": True}},
                owner_cookie,
            )
            self.assertEqual(status, 200)
            status, response, _ = self.request(
                "GET", "/api/community/feed", cookie=second_cookie
            )
            self.assertEqual(status, 503)
            self.assertEqual(response["code"], "connect_maintenance")
            status, response, _ = self.request(
                "GET", "/api/community/feed", cookie=owner_cookie
            )
            self.assertEqual(status, 200)

    def test_admin_registration_still_requires_email_verification(self):
        with patch.dict(
            os.environ,
            {
                "CLOSEBACK_ADMIN_EMAIL": "admin@example.com",
                "CLOSEBACK_ALLOW_UNVERIFIED_ADMIN": "",
            },
        ):
            status, _, _ = self.request(
                "POST",
                "/api/register",
                {
                    "name": "Beheerder",
                    "email": "admin@example.com",
                    "password": "valid-test-password",
                },
            )
            self.assertEqual(status, 202)
            self.assertEqual(len(self.sent_codes), 1)

            status, response, _ = self.request(
                "POST",
                "/api/login",
                {"email": "admin@example.com", "password": "valid-test-password"},
            )
            self.assertEqual(status, 403)
            self.assertEqual(response["code"], "email_not_verified")

            status, response, _ = self.request(
                "POST",
                "/api/verify",
                {"email": "admin@example.com", "code": "invalid"},
            )
            self.assertEqual(status, 400)
            self.assertEqual(response["code"], "invalid_verification")

    def test_admin_can_assign_free_plans_and_users_can_end_them(self):
        with patch.dict(
            os.environ,
            {
                "CLOSEBACK_ADMIN_EMAIL": "admin@example.com",
                "CLOSEBACK_ALLOW_UNVERIFIED_ADMIN": "",
            },
        ):
            admin_cookie, _ = self.create_session(
                email="admin@example.com", name="Beheerder"
            )
            user_cookie, user = self.create_session(
                email="member@example.com", name="Lid"
            )

            status, response, _ = self.request(
                "POST",
                "/api/admin/grant-plan",
                {"user_id": user["id"], "plan_id": "pro"},
                admin_cookie,
            )
            self.assertEqual(status, 200)
            self.assertEqual(response["user"]["plan_id"], "pro")
            self.assertEqual(response["user"]["plan_source"], "admin_grant")
            self.assertEqual(response["user"]["monthly_limit"], 50)

            status, response, _ = self.request(
                "GET", "/api/me", cookie=user_cookie
            )
            self.assertEqual(status, 200)
            self.assertEqual(response["user"]["plan_id"], "pro")

            status, response, _ = self.request(
                "POST", "/api/admin/grant-plan",
                {"user_id": user["id"], "plan_id": "free"},
                admin_cookie,
            )
            self.assertEqual(status, 200)
            self.assertEqual(response["user"]["plan_id"], "free")
            self.assertEqual(response["user"]["plan_source"], "admin_grant")

            status, response, _ = self.request(
                "POST", "/api/cancel-subscription", {}, user_cookie
            )
            self.assertEqual(status, 200)
            self.assertEqual(response["user"]["plan_id"], "free")
            self.assertEqual(response["user"]["plan_source"], "free")

    def test_admin_grant_does_not_replace_active_mollie_billing(self):
        with patch.dict(
            os.environ,
            {
                "CLOSEBACK_ADMIN_EMAIL": "admin@example.com",
                "CLOSEBACK_ALLOW_UNVERIFIED_ADMIN": "",
            },
        ):
            admin_cookie, _ = self.create_session(email="admin@example.com")
            _, user = self.create_session(email="paying@example.com")
            with closing(server._connect()) as connection:
                with connection:
                    connection.execute(
                        """
                        INSERT INTO subscriptions
                            (user_id, plan_id, mollie_customer_id,
                             mollie_subscription_id, status, current_period_end, updated_at)
                        VALUES (?, 'pro', 'cst_test', 'sub_test', 'active', ?, ?)
                        """,
                        (
                            user["id"],
                            int(server.time.time()) + 86400,
                            int(server.time.time()),
                        ),
                    )

            status, response, _ = self.request(
                "POST",
                "/api/admin/grant-plan",
                {"user_id": user["id"], "plan_id": "unlimited"},
                admin_cookie,
            )
            self.assertEqual(status, 409)
            self.assertEqual(response["code"], "paid_subscription_active")

    def test_local_admin_bypass_does_not_grant_production_admin_access(self):
        local_settings = {
            "CLOSEBACK_ADMIN_EMAIL": "admin@example.com",
            "CLOSEBACK_ALLOW_UNVERIFIED_ADMIN": "1",
            "CLOSEBACK_HOST": "127.0.0.1",
            "APP_BASE_URL": "http://127.0.0.1:8000",
        }
        with patch.dict(os.environ, local_settings), patch.object(
            server, "_email_settings", return_value=None
        ):
            status, response, cookie = self.request(
                "POST",
                "/api/register",
                {
                    "name": "Beheerder",
                    "email": "admin@example.com",
                    "password": "valid-test-password",
                },
            )
            self.assertEqual(status, 201)
            self.assertTrue(response["user"]["is_admin"])
            self.assertEqual(len(self.sent_codes), 0)

            with closing(server._connect()) as connection:
                user = connection.execute(
                    "SELECT email_verified FROM users WHERE email = ?",
                    ("admin@example.com",),
                ).fetchone()
            self.assertEqual(user["email_verified"], 0)

            with patch.dict(os.environ, {"APP_BASE_URL": "https://closeback.nl"}):
                status, login_response, _ = self.request(
                    "POST",
                    "/api/login",
                    {
                        "email": "admin@example.com",
                        "password": "valid-test-password",
                    },
                )
                self.assertEqual(status, 403)
                self.assertEqual(login_response["code"], "email_not_verified")

                status, admin_response, _ = self.request(
                    "GET", "/api/admin/users", cookie=cookie.split(";", 1)[0]
                )
                self.assertEqual(status, 403)
                self.assertEqual(admin_response["code"], "owner_required")

    def test_verification_code_is_invalidated_after_five_failed_attempts(self):
        with patch.dict(os.environ, {"CLOSEBACK_ADMIN_EMAIL": "admin@example.com"}):
            self.request(
                "POST",
                "/api/register",
                {
                    "name": "Beheerder",
                    "email": "admin@example.com",
                    "password": "valid-test-password",
                },
            )
            wrong_code = "000000" if self.sent_codes[0] != "000000" else "000001"
            for _ in range(5):
                status, response, _ = self.request(
                    "POST",
                    "/api/verify",
                    {"email": "admin@example.com", "code": wrong_code},
                )
                self.assertEqual(status, 400)
                self.assertEqual(response["code"], "invalid_verification")

            status, response, _ = self.request(
                "POST",
                "/api/verify",
                {"email": "admin@example.com", "code": self.sent_codes[0]},
            )
            self.assertEqual(status, 400)

    def test_free_plan_enforces_server_side_monthly_message_quota(self):
        cookie, _ = self.create_session()
        payload = {
            "topic": "Stuur een vriendelijke reactie over de offerte.",
            "recipient": "Alex",
            "purpose": "quote_followup",
            "tone": "friendly",
        }
        with patch.dict(os.environ, {"OPENAI_API_KEY": "test-key"}), patch.object(
            server, "_openai_generate", return_value="Een voorbeeldbericht."
        ):
            for _ in range(5):
                status, response, _ = self.request(
                    "POST", "/api/generate", payload, cookie
                )
                self.assertEqual(status, 200)
                self.assertEqual(response["user"]["monthly_limit"], 5)

            status, response, _ = self.request(
                "POST", "/api/generate", payload, cookie
            )
            self.assertEqual(status, 429)
            self.assertEqual(response["code"], "monthly_limit_reached")

        status, response, _ = self.request("GET", "/api/me", cookie=cookie)
        self.assertEqual(status, 200)
        self.assertEqual(response["user"]["monthly_used"], 5)

    def test_generate_supports_message_length_and_rejects_invalid_length(self):
        cookie, _ = self.create_session()
        payload = {
            "topic": "Volg de offerte vriendelijk op.",
            "recipient": "Alex",
            "industry": "Fietsenmaker",
            "purpose": "quote_followup",
            "tone": "friendly",
            "length": "short",
        }
        with patch.dict(os.environ, {"OPENAI_API_KEY": "test-key"}), patch.object(
            server, "_openai_generate", return_value="Een kort voorbeeldbericht."
        ) as generate:
            status, response, _ = self.request(
                "POST", "/api/generate", payload, cookie
            )
            self.assertEqual(status, 200)
            self.assertEqual(response["message"], "Een kort voorbeeldbericht.")
            self.assertEqual(response["generation_mode"], "ai")
            generate.assert_called_once_with(
                "Volg de offerte vriendelijk op.",
                "Alex",
                "quote_followup",
                "friendly",
                "short",
                "Test gebruiker",
                "Fietsenmaker",
            )

            payload["length"] = "too_long"
            status, response, _ = self.request(
                "POST", "/api/generate", payload, cookie
            )
        self.assertEqual(status, 400)
        self.assertEqual(response["code"], "invalid_length")

    def test_generate_uses_local_template_without_openai_key(self):
        cookie, _ = self.create_session()
        payload = {
            "topic": "Vraag vriendelijk of de klant de offerte heeft bekeken.",
            "recipient": "Alex",
            "purpose": "quote_followup",
            "tone": "friendly",
            "length": "short",
        }
        with patch.dict(os.environ, {"OPENAI_API_KEY": ""}), patch.object(
            server, "_openai_generate"
        ) as openai_generate:
            status, response, _ = self.request(
                "POST", "/api/generate", payload, cookie
            )

        self.assertEqual(status, 200)
        self.assertEqual(response["generation_mode"], "template")
        self.assertIn("Hoi Alex,", response["message"])
        self.assertIn(payload["topic"], response["message"])
        self.assertNotRegex(response["message"], r"\[[^\]]+\]")
        self.assertIn("Vriendelijke groet,\nTest gebruiker", response["message"])
        self.assertEqual(response["user"]["monthly_used"], 1)
        openai_generate.assert_not_called()

    def test_generated_messages_never_leave_unfilled_placeholders(self):
        purposes = (
            "reply",
            "quote_followup",
            "appointment",
            "thank_you",
            "review_reply",
            "complaint",
            "viewing_confirmation",
            "viewing_followup",
            "property_offer",
            "valuation",
            "rental_application",
            "listing_announcement",
            "seller_update",
            "maintenance_update",
            "key_handover",
            "service_update",
            "service_complete",
            "maintenance_reminder",
            "inspection_reminder",
            "part_order_update",
            "warranty_response",
        )
        for purpose in purposes:
            for tone in ("professional", "friendly", "direct", "personal"):
                with self.subTest(purpose=purpose, tone=tone):
                    message = server._template_generate(
                        "De afspraak is binnenkort.",
                        "Alex",
                        purpose,
                        tone,
                        "detailed",
                        "Test gebruiker",
                    )
                    self.assertNotRegex(message, r"\[[^\]]+\]")
                    self.assertTrue(message.endswith("Test gebruiker"))

    def test_generate_completes_placeholders_from_ai_response(self):
        cookie, _ = self.create_session()
        payload = {
            "topic": "Bevestig de afspraak.",
            "recipient": "Alex",
            "purpose": "appointment",
            "tone": "friendly",
        }
        with patch.dict(os.environ, {"OPENAI_API_KEY": "test-key"}), patch.object(
            server,
            "_openai_generate",
            return_value="Hoi Alex, de afspraak is op [datum en tijd].\n\n[Je naam]",
        ):
            status, response, _ = self.request(
                "POST", "/api/generate", payload, cookie
            )

        self.assertEqual(status, 200)
        self.assertNotRegex(response["message"], r"\[[^\]]+\]")
        self.assertIn("een passend moment", response["message"])
        self.assertTrue(response["message"].endswith("Test gebruiker"))

    def test_real_estate_message_template_uses_account_name_and_situation(self):
        cookie, _ = self.create_session()
        payload = {
            "topic": "Bezichtiging van Dorpsstraat 4 op dinsdag om 15:00.",
            "recipient": "Alex",
            "purpose": "viewing_confirmation",
            "tone": "friendly",
            "length": "short",
        }
        with patch.dict(os.environ, {"OPENAI_API_KEY": ""}):
            status, response, _ = self.request(
                "POST", "/api/generate", payload, cookie
            )
        self.assertEqual(status, 200)
        self.assertIn("Hoi Alex,", response["message"])
        self.assertIn("woning wilt bekijken", response["message"])
        self.assertIn("Test gebruiker", response["message"])
        self.assertIn(payload["topic"], response["message"])

    def test_service_templates_adapt_to_bicycle_and_auto_businesses(self):
        cookie, _ = self.create_session()
        payload = {
            "topic": "De reparatie is afgerond. Ophalen kan morgen om 15:00.",
            "recipient": "Alex",
            "industry": "Fietsenmaker",
            "purpose": "service_complete",
            "tone": "friendly",
            "length": "short",
        }
        with patch.dict(os.environ, {"OPENAI_API_KEY": ""}):
            status, response, _ = self.request(
                "POST", "/api/generate", payload, cookie
            )
            self.assertEqual(status, 200)
            self.assertIn(
                "De afgesproken werkzaamheden aan je fiets zijn afgerond",
                response["message"],
            )

            payload.update(
                {
                    "industry": "Autobedrijf",
                    "purpose": "inspection_reminder",
                    "topic": "De keuring komt eraan. Stel een afspraak voor.",
                }
            )
            status, response, _ = self.request(
                "POST", "/api/generate", payload, cookie
            )
        self.assertEqual(status, 200)
        self.assertIn("APK-keuring van je auto", response["message"])

    def test_paid_plans_enforce_pro_limit_and_allow_unlimited_messages(self):
        cookie, user = self.create_session()
        with closing(server._connect()) as connection:
            with connection:
                connection.execute(
                    """
                    INSERT INTO subscriptions
                        (user_id, plan_id, status, current_period_end, updated_at)
                    VALUES (?, 'pro', 'active', ?, ?)
                    """,
                    (
                        user["id"],
                        int(server.time.time()) + 86400,
                        int(server.time.time()),
                    ),
                )

        payload = {
            "topic": "Volg de aanvraag vriendelijk op.",
            "recipient": "",
            "purpose": "reply",
            "tone": "professional",
        }
        with patch.dict(os.environ, {"OPENAI_API_KEY": "test-key"}), patch.object(
            server, "_openai_generate", return_value="Een voorbeeldbericht."
        ):
            for _ in range(50):
                status, _, _ = self.request("POST", "/api/generate", payload, cookie)
                self.assertEqual(status, 200)
            status, response, _ = self.request(
                "POST", "/api/generate", payload, cookie
            )
            self.assertEqual(status, 429)
            self.assertEqual(response["code"], "monthly_limit_reached")

            with closing(server._connect()) as connection:
                with connection:
                    connection.execute(
                        "UPDATE subscriptions SET plan_id = 'unlimited' WHERE user_id = ?",
                        (user["id"],),
                    )
            for _ in range(2):
                status, response, _ = self.request(
                    "POST", "/api/generate", payload, cookie
                )
                self.assertEqual(status, 200)
                self.assertIsNone(response["user"]["monthly_limit"])

    def test_failed_ai_generation_refunds_reserved_message(self):
        cookie, _ = self.create_session()
        payload = {
            "topic": "Beantwoord een klantvraag.",
            "recipient": "",
            "purpose": "reply",
            "tone": "professional",
        }
        with patch.dict(os.environ, {"OPENAI_API_KEY": "test-key"}), patch.object(
            server, "_openai_generate", side_effect=RuntimeError("AI unavailable")
        ):
            status, response, _ = self.request(
                "POST", "/api/generate", payload, cookie
            )
        self.assertEqual(status, 503)
        self.assertEqual(response["code"], "ai_unavailable")
        status, response, _ = self.request("GET", "/api/me", cookie=cookie)
        self.assertEqual(status, 200)
        self.assertEqual(response["user"]["monthly_used"], 0)

    def test_mollie_checkout_webhook_and_cancellation_update_account_plan(self):
        cookie, _ = self.create_session()
        env = {
            "MOLLIE_API_KEY": "test-key",
            "APP_BASE_URL": "https://closeback.example",
            "CLOSEBACK_LEGAL_NAME": "Closeback B.V.",
            "CLOSEBACK_LEGAL_ADDRESS": "Voorbeeldstraat 1, Utrecht",
            "CLOSEBACK_VAT_NUMBER": "NL123456789B01",
            "CLOSEBACK_KVK_NUMBER": "12345678",
        }
        with patch.dict(
            os.environ,
            {
                **env,
                "CLOSEBACK_LEGAL_NAME": "",
                "CLOSEBACK_LEGAL_ADDRESS": "",
            },
        ):
            status, response, _ = self.request(
                "POST", "/api/checkout", {"plan": "pro"}, cookie
            )
        self.assertEqual(status, 503)
        self.assertEqual(response["code"], "subscription_invoice_not_configured")

        with patch.dict(os.environ, env), patch.object(
            server, "_mollie_api"
        ) as mollie_api:
            mollie_api.side_effect = [
                {"id": "cst_test123"},
                {
                    "id": "tr_test123",
                    "_links": {"checkout": {"href": "https://checkout.mollie.com/test"}},
                },
            ]
            status, response, _ = self.request(
                "POST", "/api/checkout", {"plan": "pro"}, cookie
            )
        self.assertEqual(status, 200)
        self.assertEqual(
            response["checkout_url"], "https://checkout.mollie.com/test"
        )

        with patch.dict(os.environ, env), patch.object(
            server, "_mollie_api"
        ) as mollie_api:
            mollie_api.side_effect = [
                {
                    "id": "tr_test123",
                    "status": "paid",
                    "amount": {"currency": "EUR", "value": "6.04"},
                    "customerId": "cst_test123",
                    "paidAt": "2026-12-01T10:00:00+00:00",
                },
                {
                    "id": "sub_test123",
                    "status": "active",
                    "nextPaymentDate": "2027-01-01",
                },
            ]
            status, response = self.request_form(
                "/api/mollie-webhook", {"id": "tr_test123"}
            )
        self.assertEqual(status, 200)
        self.assertTrue(response["ok"])

        status, response, _ = self.request("GET", "/api/me", cookie=cookie)
        self.assertEqual(status, 200)
        self.assertEqual(response["user"]["plan_id"], "pro")
        self.assertEqual(response["user"]["monthly_limit"], 50)
        status, response, _ = self.request("GET", "/api/invoices", cookie=cookie)
        self.assertEqual(status, 200)
        self.assertEqual(len(response["invoices"]), 1)
        self.assertEqual(response["invoices"][0]["source_type"], "subscription")
        status, response, _ = self.request(
            "GET", f"/api/invoices/{response['invoices'][0]['id']}", cookie=cookie
        )
        self.assertEqual(status, 200)
        invoice = response["invoice"]
        self.assertEqual(invoice["kind"], "subscription")
        self.assertEqual(invoice["status"], "paid")
        self.assertEqual(invoice["subtotal_cents"], 499)
        self.assertEqual(invoice["vat_cents"], 105)
        self.assertEqual(invoice["total_cents"], 604)
        self.assertEqual(invoice["seller"]["business_name"], "Closeback B.V.")

        with patch.dict(os.environ, env), patch.object(
            server, "_mollie_api", return_value={}
        ):
            status, response, _ = self.request(
                "POST", "/api/cancel-subscription", {}, cookie
            )
        self.assertEqual(status, 200)
        self.assertEqual(response["user"]["subscription_status"], "canceled")

        with patch.dict(os.environ, env), patch.object(
            server, "_mollie_api"
        ) as mollie_api:
            mollie_api.side_effect = [
                {
                    "id": "tr_recurring123",
                    "status": "paid",
                    "amount": {"currency": "EUR", "value": "6.04"},
                    "customerId": "cst_test123",
                    "subscriptionId": "sub_test123",
                    "paidAt": "2027-01-01T10:00:00+00:00",
                },
                {"nextPaymentDate": "2027-02-01"},
            ]
            status, response = self.request_form(
                "/api/mollie-webhook", {"id": "tr_recurring123"}
            )
        self.assertEqual(status, 200)
        self.assertTrue(response["ok"])
        status, response, _ = self.request("GET", "/api/me", cookie=cookie)
        self.assertEqual(status, 200)
        self.assertEqual(response["user"]["subscription_status"], "canceled")
        status, response, _ = self.request("GET", "/api/invoices", cookie=cookie)
        self.assertEqual(status, 200)
        self.assertEqual(len(response["invoices"]), 2)

    def test_admin_can_view_accounts_and_cancel_a_mollie_subscription(self):
        with patch.dict(os.environ, {"CLOSEBACK_ADMIN_EMAIL": "admin@example.com"}):
            admin_cookie, admin = self.create_session(
                "admin@example.com", "Closeback beheerder"
            )
            member_cookie, member = self.create_session(
                "member@example.com", "Closeback klant"
            )
            self.assertTrue(admin["is_admin"])
            self.assertFalse(member["is_admin"])

            status, response, _ = self.request(
                "GET", "/api/admin/users", cookie=member_cookie
            )
            self.assertEqual(status, 403)
            self.assertEqual(response["code"], "owner_required")

            with closing(server._connect()) as connection:
                with connection:
                    connection.execute(
                        """
                        INSERT INTO subscriptions
                            (user_id, plan_id, mollie_customer_id,
                             mollie_subscription_id, status, current_period_end,
                             updated_at)
                        VALUES (?, 'pro', 'cst_member', 'sub_member',
                                'active', ?, ?)
                        """,
                        (
                            member["id"],
                            int(server.time.time()) + 86400,
                            int(server.time.time()),
                        ),
                    )

            status, response, _ = self.request(
                "GET", "/api/admin/users", cookie=admin_cookie
            )
            self.assertEqual(status, 200)
            self.assertEqual(len(response["users"]), 2)
            listed_member = next(
                user for user in response["users"] if user["id"] == member["id"]
            )
            self.assertEqual(listed_member["plan_id"], "pro")
            self.assertNotIn("password_hash", listed_member)

            with patch.object(server, "_mollie_api", return_value={}):
                status, response, _ = self.request(
                    "POST",
                    "/api/admin/cancel-subscription",
                    {"user_id": member["id"]},
                    admin_cookie,
                )
            self.assertEqual(status, 200)
            self.assertEqual(response["user"]["subscription_status"], "canceled")
            self.assertFalse(response["user"]["is_admin"])

    def test_dedicated_message_and_admin_pages_are_served(self):
        status, content = self.request_text("/closeback-app")
        self.assertEqual(status, 200)
        self.assertIn("Alles voor je klantcontact", content)

        status, content = self.request_text("/closeback-connect")
        self.assertEqual(status, 200)
        self.assertIn("CLOSEBACK CONNECT", content)
        self.assertIn("Deel kennis", content)

        status, content = self.request_text("/closeback-connect/feed")
        self.assertEqual(status, 200)
        self.assertIn("Ondernemersfeed", content)

        status, content = self.request_text("/berichten")
        self.assertEqual(status, 200)
        self.assertIn("Maak een bericht dat bij je klant past", content)
        self.assertIn('id="quickPrompts"', content)
        self.assertIn('id="industry"', content)

        status, content = self.request_text("/profiel")
        self.assertEqual(status, 200)
        self.assertIn("Profiel en abonnement", content)

        status, content = self.request_text("/facturen")
        self.assertEqual(status, 200)
        self.assertIn("Facturen maken en bewaren", content)

        status, content = self.request_text("/netwerk")
        self.assertEqual(status, 200)
        self.assertIn("CLOSEBACK CONNECT", content)
        self.assertIn("Ondernemersfeed", content)

        status, content = self.request_text("/connectback")
        self.assertEqual(status, 200)
        self.assertIn("CLOSEBACK CONNECT", content)

        status, content = self.request_text("/admin")
        self.assertEqual(status, 200)
        self.assertIn("Beheerdersomgeving", content)


if __name__ == "__main__":
    unittest.main()
