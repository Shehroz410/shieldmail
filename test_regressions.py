"""Regression tests for the 2026-12-07 live-test bugs.

All network access is mocked; no real mailbox is touched.
Run: python -m unittest test_regressions -v
"""
import glob
import json
import os
import sys
import shutil
import subprocess
from pathlib import Path
import socket
import unittest
import uuid
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import patch

import database
from app import app
from scanner.parser import parse_direct_input, parse_eml_bytes
from scanner.engine import run_full_scan
from scanner.live_inbox import fetch_microsoft_graph_messages

PUBLIC_DNS = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]


@contextmanager
def mocked_network(head_side_effect=None, head_return=None, dns_side_effect=None):
    head_kwargs = {}
    if head_side_effect is not None:
        head_kwargs["side_effect"] = head_side_effect
    elif head_return is not None:
        head_kwargs["return_value"] = head_return
    else:
        head_kwargs["side_effect"] = Exception("network disabled in tests")
    dns_kwargs = {"side_effect": dns_side_effect} if dns_side_effect else {"return_value": PUBLIC_DNS}
    with patch("scanner.unshortener.socket.getaddrinfo", **dns_kwargs), \
         patch("scanner.unshortener.requests.Session.head", **head_kwargs), \
         patch("scanner.link_checker.Config.SAFE_BROWSING_API_KEY", ""), \
         patch("scanner.ai_analyzer.Config.GEMINI_API_KEY", ""):
        yield


def scan(parsed, user_id=None, save=False, **net):
    with mocked_network(**net):
        return run_full_scan(parsed, user_id=user_id, save_to_db=save)


def nayapay_parsed():
    body = """<html><body><p>Dear Customer, your transaction was successful.</p>
    <p><a href="https://nayapay.com">Visit NayaPay</a></p>
    <p>Call: <a href="tel:+9221111222729">021-111-222-729</a>
    Email: <a href="mailto:support@nayapay.com">support@nayapay.com</a></p></body></html>"""
    parsed = parse_direct_input("NayaPay <service@nayapay.com>", "Transaction Notification", body)
    parsed.headers = {"Authentication-Results": "mx.google.com; spf=pass dkim=pass dmarc=pass"}
    return parsed


def paypal_parsed():
    return parse_direct_input(
        "PayPal Support <support@paypa1-secure.example>",
        "Urgent: verify your account now",
        "Dear customer, urgent action required. Verify your password immediately "
        "and send a wire transfer. Click https://bit.ly/verify-account-example "
        "and scan the QR code to make payment.",
        reply_to="help@different-domain.example",
    )


class RegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        database.init_db()
        cls.client = app.test_client()

    def make_user(self):
        return database.create_user(
            email=f"regression-{uuid.uuid4().hex}@example.test", auth_provider="test")

    def drop_user(self, user_id):
        database.clear_scan_history(user_id=user_id)
        database.execute_sql("DELETE FROM trusted_senders WHERE user_id = ?", (user_id,))
        database.execute_sql("DELETE FROM mailbox_messages WHERE user_id = ?", (user_id,))
        database.execute_sql("DELETE FROM users WHERE id = ?", (user_id,))

    # 1. NayaPay false positive
    def test_nayapay_bank_alert_is_safe(self):
        result = scan(nayapay_parsed())
        self.assertLessEqual(result["final_risk_score"], 15)
        self.assertEqual(result["verdict"], "Safe")
        self.assertFalse(any(i["rule_id"] == "RULE-SSRF-01" for i in result["indicators"]))
        statuses = {l["url"].split(":")[0]: l["status"] for l in result["links"]}
        self.assertEqual(statuses["tel"], "non_web")
        self.assertEqual(statuses["mailto"], "non_web")
        self.assertEqual(result["spf_status"], "PASS")

    def test_private_ip_link_still_blocked(self):
        parsed = parse_direct_input("X <x@example.com>", "hi",
                                    "click http://169.254.169.254/latest/meta-data/")
        result = scan(parsed)
        self.assertGreaterEqual(result["final_risk_score"], 70)
        self.assertTrue(any(i["rule_id"] == "RULE-SSRF-01" for i in result["indicators"]))

    def test_dns_failure_is_not_ssrf(self):
        parsed = parse_direct_input("X <x@example.com>", "hi",
                                    "see https://unresolvable.example/page")
        result = scan(parsed, dns_side_effect=socket.gaierror("no such host"))
        self.assertFalse(any(i["rule_id"] == "RULE-SSRF-01" for i in result["indicators"]))
        self.assertEqual(result["links"][0]["status"], "unverified")

    # 2. Score differentiation / calibration
    def test_scores_differentiate_and_calibrate(self):
        nayapay = scan(nayapay_parsed())["final_risk_score"]
        paypal = scan(paypal_parsed())["final_risk_score"]
        safe = scan(parse_direct_input(
            "Ahmed <ahmed@company.example>", "Meeting tomorrow at 10am",
            "Hi, lets meet tomorrow at 10am to discuss the project plan. Thanks.")
        )["final_risk_score"]
        private = scan(parse_direct_input(
            "X <x@example.com>", "hi", "click http://10.0.0.5/admin"))["final_risk_score"]
        self.assertLessEqual(nayapay, 15)
        self.assertGreaterEqual(paypal, 70)
        self.assertLessEqual(safe, 5)
        self.assertGreaterEqual(private, 70)
        self.assertEqual(len({nayapay, paypal, private}), 3)

    # 3. Shortened links
    def test_unresolved_shortener_flagged_not_clean(self):
        result = scan(paypal_parsed())
        link = result["links"][0]
        self.assertEqual(link["status"], "unresolved_shortener")
        self.assertIsNone(link["final_url"])
        self.assertGreaterEqual(link["risk_score"], 40)
        self.assertTrue(any(i["rule_id"] == "RULE-URL-SHORTENER-16" for i in result["indicators"]))

    def test_resolved_shortener_shows_destination(self):
        parsed = parse_direct_input("News <news@example.com>", "Story",
                                    "Read https://bit.ly/story-example")
        redirect = SimpleNamespace(status_code=302,
                                   headers={"Location": "https://example.com/story"})
        result = scan(parsed, head_return=redirect)
        link = result["links"][0]
        self.assertEqual(link["final_url"], "https://example.com/story")
        self.assertEqual(link["domain"], "example.com")
        self.assertTrue(any("Redirect expanded" in r for r in link["reasons"]))

    def test_shortener_redirect_to_private_ip_blocked(self):
        parsed = parse_direct_input("News <news@example.com>", "Story",
                                    "Read https://bit.ly/story-example")
        redirect = SimpleNamespace(status_code=302,
                                   headers={"Location": "http://169.254.169.254/latest/"})
        result = scan(parsed, head_return=redirect)
        self.assertEqual(result["links"][0]["status"], "ssrf_blocked")
        self.assertTrue(any(i["rule_id"] == "RULE-SSRF-01" for i in result["indicators"]))

    # 4. QR / BEC language
    def test_qr_and_bec_signals_fire(self):
        parsed = parse_direct_input(
            "Finance <finance@vendor-example.com>", "Payment request",
            "Please scan the QR code to make payment today. Also arrange an "
            "urgent wire transfer to our new account, first time payment, keep confidential.")
        result = scan(parsed)
        rule_ids = {i["rule_id"] for i in result["indicators"]}
        self.assertIn("RULE-QUISHING-QR-06", rule_ids)
        self.assertIn("RULE-BEC-WIRE-18", rule_ids)
        self.assertGreaterEqual(result["final_risk_score"], 31)

    def test_qr_image_attachment_raises_quishing(self):
        parsed = parse_direct_input(
            "Billing <billing@vendor-example.com>", "Pay now",
            "Scan the QR code in the attached image to make payment.")
        parsed.attachments = [{"filename": "qr.png", "size": 10,
                               "content_type": "image/png", "content": b"not-a-real-png"}]
        result = scan(parsed)
        self.assertTrue(result["content_analysis"]["quishing_suspected"])
        self.assertTrue(any("Quishing Suspected" in i["type"] for i in result["indicators"]))

    # 6. Allowlist
    def test_allowlist_scores_low_but_malicious_link_still_blocks(self):
        user = self.make_user()
        try:
            database.add_allowlist_entry(user["id"], "example-bank.com", "My bank")
            body = ('<p>Your payment is complete.</p>'
                    '<p><a href="tel:+920000000">Call</a> '
                    '<a href="mailto:help@example-bank.com">Email</a></p>')
            parsed = parse_direct_input("Example Bank <alerts@example-bank.com>",
                                        "Payment complete", body)
            result = scan(parsed, user_id=user["id"])
            self.assertTrue(result["is_allowlisted"])
            self.assertLessEqual(result["final_risk_score"], 12)
            self.assertIn("allowlist", result["action"])

            evil = parse_direct_input(
                "Example Bank <alerts@example-bank.com>", "Verify",
                '<a href="http://login-verify-account.xyz/steal">https://example-bank.com/login</a>')
            evil_result = scan(evil, user_id=user["id"])
            self.assertGreaterEqual(evil_result["final_risk_score"], 70)
        finally:
            self.drop_user(user["id"])

    def test_allowlist_api(self):
        user = self.make_user()
        try:
            with self.client.session_transaction() as sess:
                sess["user_id"] = user["id"]
            res = self.client.post("/api/allowlist",
                                   json={"entry": "nayapay.com", "reason": "Bank alerts"})
            self.assertEqual(res.status_code, 200)
            listed = self.client.get("/api/allowlist").get_json()["allowlist"]
            self.assertEqual([row["entry"] for row in listed], ["nayapay.com"])
            res = self.client.delete(f"/api/allowlist/{listed[0]['id']}")
            self.assertEqual(res.status_code, 200)
            self.assertEqual(self.client.get("/api/allowlist").get_json()["allowlist"], [])
        finally:
            with self.client.session_transaction() as sess:
                sess.clear()
            self.drop_user(user["id"])

    # 7. Consistency: logging, rationale persistence, auth, authority vector
    def test_safe_and_phishing_both_logged_with_original_rationale(self):
        user = self.make_user()
        try:
            safe = scan(parse_direct_input(
                "Ahmed <ahmed@company.example>", "Meeting tomorrow",
                "Lets meet tomorrow to discuss the plan."),
                user_id=user["id"], save=True)
            phish = scan(paypal_parsed(), user_id=user["id"], save=True)
            history = database.get_scan_history(user_id=user["id"])
            self.assertEqual({row["id"] for row in history},
                             {safe["scan_id"], phish["scan_id"]})
            details = database.get_scan_details(phish["scan_id"], user_id=user["id"])
            self.assertEqual(details["ai_summary"], phish["ai_analysis"]["summary_verdict"])
            self.assertEqual(details["ai_analysis"]["authority_score"],
                             phish["ai_analysis"]["authority_score"])
            self.assertTrue(details["action"])
            self.assertTrue(all(ind["rule_id"] for ind in details["indicators"]))
        finally:
            self.drop_user(user["id"])

    def test_missing_auth_is_not_passed(self):
        raw = (b"From: Sender <sender@unknown-example.com>\r\n"
               b"Subject: Hello\r\nContent-Type: text/plain\r\n\r\nHello there.")
        result = scan(parse_eml_bytes(raw))
        self.assertEqual(result["spf_status"], "NOT PROVIDED")
        self.assertTrue(any(i["rule_id"] == "RULE-AUTH-MISSING-19"
                            for i in result["indicators"]))

    def test_authority_vector_matches_impersonation(self):
        result = scan(paypal_parsed())
        self.assertGreaterEqual(result["ai_analysis"]["authority_score"], 50)

    # 8. Truthful quarantine/flagging
    def test_quarantine_campaign_flags_only_and_requires_auth(self):
        with self.client.session_transaction() as sess:
            sess.clear()
        res = self.client.post("/api/inbox/quarantine-campaign",
                               json={"email_ids": ["gmail_x"], "theme": "test"})
        self.assertEqual(res.status_code, 401)

        user = self.make_user()
        try:
            database.upsert_mailbox_messages(user["id"], 1, [{
                "id": "gmail_flag_test", "sender": "a@example.test",
                "subject": "Phish", "risk": 90, "provider": "gmail_oauth"}])
            with self.client.session_transaction() as sess:
                sess["user_id"] = user["id"]
            res = self.client.post("/api/inbox/quarantine-campaign",
                                   json={"email_ids": ["gmail_flag_test"], "theme": "test"})
            data = res.get_json()
            self.assertEqual(data["flagged_count"], 1)
            self.assertEqual(data["quarantined_ids"], [])
            self.assertIn("not moved", data["message"])
            row = database.get_mailbox_messages(user["id"])[0]
            self.assertIn("not moved", row["action"])
        finally:
            with self.client.session_transaction() as sess:
                sess.clear()
            self.drop_user(user["id"])

    # 9. Outlook / Microsoft Graph fetch (mocked)
    def test_microsoft_graph_fetch_parses_messages(self):
        payload = {"value": [{
            "id": "AAMkAGI2-long-message-id-1234567890",
            "subject": "Invoice due",
            "bodyPreview": "Please pay the invoice at https://example.com/pay",
            "from": {"emailAddress": {"name": "Billing", "address": "billing@vendor-example.com"}},
            "replyTo": [{"emailAddress": {"address": "replies@other-example.com"}}],
            "receivedDateTime": "2026-12-07T10:00:00Z",
            "hasAttachments": True,
        }]}
        fake = SimpleNamespace(status_code=200, json=lambda: payload)
        with patch("scanner.live_inbox.requests.get", return_value=fake):
            result = fetch_microsoft_graph_messages("fake-token", user_id=999001)
        self.assertTrue(result["success"])
        email_row = result["emails"][0]
        self.assertEqual(email_row["provider"], "microsoft_oauth")
        self.assertEqual(email_row["reply_to"], "replies@other-example.com")
        self.assertIn("risk", email_row)
        self.assertEqual(email_row["links_count"], 1)

    # Sample emails + app smoke
    def test_sample_emails_verdicts(self):
        expected_safe = {"authentic_netflix_receipt.eml", "safe_amazon_receipt.eml"}
        for path in sorted(glob.glob("sample_emails/*.eml")):
            with open(path, "rb") as fh:
                result = scan(parse_eml_bytes(fh.read()))
            name = path.split("/")[-1]
            if name in expected_safe:
                self.assertEqual(result["verdict"], "Safe", name)
            else:
                self.assertEqual(result["verdict"], "High Risk / Phishing", name)

    def test_app_smoke_and_scan_endpoint(self):
        self.assertEqual(self.client.get("/").status_code, 200)
        self.assertEqual(self.client.get("/api/auth/config").status_code, 200)
        with mocked_network():
            res = self.client.post("/api/scan/direct", json={
                "sender": "Ahmed <ahmed@company.example>",
                "subject": "Meeting tomorrow",
                "body": "Lets meet tomorrow to discuss the plan.",
            })
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()["verdict"], "Safe")


class SecretPersistenceTests(unittest.TestCase):
    """Serverless restart simulation: secrets must be stable across
    processes when any hosting env secret exists (Gmail 'connect kiya but
    connect show nai huwa' bug), with dedicated env vars taking precedence."""

    def _config_in_subprocess(self, env_extra):
        import os, subprocess, sys
        env = {k: v for k, v in os.environ.items()
               if k not in ("SECRET_KEY", "ENCRYPTION_KEY", "ENCRYPTION_MASTER_KEY",
                            "GOOGLE_CLIENT_SECRET", "GOOGLE_OAUTH_CLIENT_SECRET",
                            "MICROSOFT_CLIENT_SECRET", "DATABASE_URL", "POSTGRES_URL",
                            "GEMINI_API_KEY")}
        env.update(env_extra)
        env["DATABASE_PATH"] = "/tmp/shieldmail_test_restart.db"
        code = (
            "import hashlib, json;"
            "from config import Config;"
            "from scanner.crypto import encrypt_credential, decrypt_credential;"
            "ct = encrypt_credential('mailbox-token-fixture');"
            "print(json.dumps({"
            "'secret_hash': hashlib.sha256(Config.SECRET_KEY.encode()).hexdigest(),"
            "'enc_hash': hashlib.sha256(Config.ENCRYPTION_MASTER_KEY.encode()).hexdigest(),"
            "'stable': Config.SESSION_PERSISTENCE_STABLE,"
            "'secret_source': Config.SECRET_KEY_SOURCE,"
            "'ciphertext': ct,"
            "'roundtrip': decrypt_credential(ct)}))"
        )
        out = subprocess.run([sys.executable, "-c", code], capture_output=True,
                             text=True, env=env, cwd=".", timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr[-2000:])
        return json.loads(out.stdout.strip().splitlines()[-1])

    def test_derived_secrets_survive_restart(self):
        env = {"GOOGLE_CLIENT_SECRET": "fixture-google-secret-for-tests"}
        first = self._config_in_subprocess(env)
        second = self._config_in_subprocess(env)  # simulated cold start
        self.assertTrue(first["stable"])
        self.assertEqual(first["secret_source"], "derived")
        self.assertEqual(first["secret_hash"], second["secret_hash"])
        self.assertEqual(first["enc_hash"], second["enc_hash"])
        self.assertNotEqual(first["secret_hash"], first["enc_hash"])  # domain separation
        self.assertEqual(first["roundtrip"], "mailbox-token-fixture")

    def test_dedicated_env_vars_take_precedence(self):
        env = {"GOOGLE_CLIENT_SECRET": "fixture-google-secret-for-tests",
               "SECRET_KEY": "fixture-dedicated-secret",
               "ENCRYPTION_KEY": "fixture-dedicated-encryption"}
        import hashlib
        result = self._config_in_subprocess(env)
        self.assertEqual(result["secret_source"], "env")
        self.assertEqual(result["secret_hash"],
                         hashlib.sha256(b"fixture-dedicated-secret").hexdigest())

    def test_no_env_secret_is_flagged_ephemeral(self):
        result = self._config_in_subprocess({})
        self.assertFalse(result["stable"])
        self.assertEqual(result["secret_source"], "ephemeral")

    def test_decrypt_failure_surfaces_clear_reconnect_error(self):
        database.init_db()
        user = database.create_user(
            email=f"decrypt-{uuid.uuid4().hex}@example.test", auth_provider="test")
        try:
            mb_id = database.add_user_mailbox(
                user["id"], "gmail_oauth", "fixture@example.test",
                '{"access_token": "fixture", "refresh_token": "fixture"}')
            # Corrupt the stored ciphertext to simulate an encryption-key change.
            database.execute_sql(
                "UPDATE user_mailboxes SET encrypted_credentials = ? WHERE id = ?",
                ("v1:aW52YWxpZA==:aW52YWxpZA==", mb_id))
            client = app.test_client()
            with client.session_transaction() as sess:
                sess["user_id"] = user["id"]
                sess["user_email"] = user["email"]
            res = client.post("/api/inbox/sync")
            self.assertEqual(res.status_code, 401)
            payload = res.get_json()
            self.assertEqual(payload["status"], "reconnect_required")
            self.assertIn("could not be decrypted", payload["error"])
            inbox = client.get("/api/inbox").get_json()
            self.assertIn("could not be decrypted", inbox.get("error") or "")
        finally:
            database.execute_sql("DELETE FROM user_mailboxes WHERE user_id = ?", (user["id"],))
            database.execute_sql("DELETE FROM users WHERE id = ?", (user["id"],))


class Round2HardeningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        database.init_db()

    def test_encoded_ip_ssrf_forms_blocked(self):
        from scanner.unshortener import validate_url_target
        with patch("scanner.unshortener.socket.getaddrinfo", return_value=PUBLIC_DNS):
            for url in ("http://2130706433/", "http://0x7f000001/", "http://017700000001/",
                        "http://127.1/", "http://0177.0.0.1/", "http://2852039166/",
                        "http://localhost/admin", "http://printer.local/"):
                self.assertEqual(validate_url_target(url)["category"], "private_ip", url)
            self.assertEqual(validate_url_target("https://example.com/")["category"], "ok")

    def test_link_free_scams_not_safe_and_legit_stays_low(self):
        scams = [
            ("IT Helpdesk <help@company.example>", "Password expiry",
             "Your password expires today. Reply to this email with your current password so we can renew it immediately."),
            ("Promo <promo@crypto.example>", "Double your BTC",
             "Send 0.1 BTC and we will send back 0.2 BTC. Limited time, act now!"),
            ("CEO <ceo@company.example>", "Quick task",
             "Buy gift cards urgently and send me the codes. Keep this confidential."),
            ("Accounts <accounts@realcompany.example>", "Updated bank details",
             "Please update our bank account details for future payments and pay the invoice to the new account today."),
        ]
        for sender, subject, body in scams:
            result = scan(parse_direct_input(sender, subject, body))
            self.assertGreaterEqual(result["final_risk_score"], 50, subject)
        legit = [
            ("HBL <alerts@hbl.com>", "Your OTP",
             "Your one-time password is 123456. Do not share it. HBL will never ask for your OTP."),
            ("Billing <billing@vendor.example>", "Invoice #123 due",
             "Please pay invoice 123 using https://pay.vendor.example/invoice/123 Thank you."),
            ("Netflix <info@mailer.netflix.com>", "Update your payment details",
             "Please update your payment information at https://www.netflix.com/youraccount"),
        ]
        for sender, subject, body in legit:
            result = scan(parse_direct_input(sender, subject, body))
            self.assertLessEqual(result["final_risk_score"], 30, subject)

    def test_html_svg_double_extension_attachments_flagged(self):
        for name in ("page.html", "img.svg", "invoice.exe.pdf", "archive.tar.gz"):
            result = scan(parse_direct_input("A <a@example.com>", "file", "see attached",
                                             attachments_names=[name]))
            self.assertGreaterEqual(result["final_risk_score"], 50, name)
        ok = scan(parse_direct_input("A <a@example.com>", "file", "see attached",
                                     attachments_names=["invoice.pdf"]))
        self.assertLessEqual(ok["final_risk_score"], 30)

    def test_api_type_confusion_returns_json_400_not_500(self):
        client = app.test_client()
        with mocked_network():
            for payload in ({"sender": 123, "body": "hi"},
                            {"sender": "a@b.com", "body": ["x"]},
                            {"sender": "a@b.com", "body": "hi", "attachments": "evil.exe"},
                            {"sender": "a@b.com", "body": "hi", "attachments": [123]}):
                res = client.post("/api/scan/direct", json=payload)
                self.assertEqual(res.status_code, 400, payload)
                self.assertIn("error", res.get_json())
            res = client.post("/api/auth/register", json={"email": 123, "password": "secret1"})
            self.assertEqual(res.status_code, 400)
            res = client.post("/api/auth/register",
                              json={"email": "a@b.com' OR '1'='1", "password": "secret1"})
            self.assertEqual(res.status_code, 400)
            import io as _io
            res = client.post("/api/scan/eml",
                              data={"eml_file": (_io.BytesIO(b"garbage"), "x.eml")},
                              content_type="multipart/form-data")
            self.assertEqual(res.status_code, 400)
            res = client.get("/api/sample/..%2f..%2fconfig")
            self.assertEqual(res.status_code, 404)
            self.assertIn("error", res.get_json())

    def test_idor_delete_returns_404_and_keeps_owner_data(self):
        email_a = f"r2a-{uuid.uuid4().hex[:8]}@example.test"
        email_b = f"r2b-{uuid.uuid4().hex[:8]}@example.test"
        ca, cb = app.test_client(), app.test_client()
        self.assertEqual(ca.post("/api/auth/register",
                                 json={"email": email_a, "password": "secret123"}).status_code, 200)
        self.assertEqual(cb.post("/api/auth/register",
                                 json={"email": email_b, "password": "secret123"}).status_code, 200)
        entry_id = ca.post("/api/allowlist", json={"entry": "bank.example"}).get_json()["id"]
        self.assertEqual(cb.delete(f"/api/allowlist/{entry_id}").status_code, 404)
        self.assertEqual(len(ca.get("/api/allowlist").get_json()["allowlist"]), 1)
        # history limit is clamped, negative does not dump everything
        with mocked_network():
            ca.post("/api/scan/direct", json={"sender": "a@b.example", "subject": "hi", "body": "hello"})
        self.assertLessEqual(len(ca.get("/api/history?limit=-5").get_json()["history"]), 1)

    def test_settings_toggles_affect_scans(self):
        client = app.test_client()
        email = f"r2s-{uuid.uuid4().hex[:8]}@example.test"
        client.post("/api/auth/register", json={"email": email, "password": "secret123"})
        res = client.post("/api/settings", json={
            "enable_unshortener": False, "auto_quarantine": False,
            "disabled_rules": ["RULE-BEC-WIRE-18", "BOGUS-RULE"]})
        self.assertEqual(res.status_code, 200)
        prefs = client.get("/api/settings").get_json()["preferences"]
        self.assertFalse(prefs["enable_unshortener"])
        self.assertEqual(prefs["disabled_rules"], ["RULE-BEC-WIRE-18"])
        with mocked_network():
            scan_res = client.post("/api/scan/direct", json={
                "sender": "P <p@paypa1.example>", "subject": "urgent",
                "body": "verify your password https://bit.ly/xyz"})
        payload = scan_res.get_json()
        self.assertEqual(payload["links"][0]["status"], "not_expanded")
        self.assertIn("auto-flag off", payload["action"])
        bad = client.post("/api/settings", json={"enable_unshortener": "yes"})
        self.assertEqual(bad.status_code, 400)

    def test_oauth_state_required_and_host_header_not_reflected(self):
        client = app.test_client()
        res = client.get("/api/auth/google/callback?code=fake&state=wrong")
        self.assertIn("invalid_state", res.headers.get("Location", ""))
        res = client.get("/api/auth/google/mailbox/callback?code=fake&state=wrong")
        self.assertIn("invalid_state", res.headers.get("Location", ""))
        cfg = client.get("/api/auth/config", headers={"Host": "evil.example"}).get_json()
        self.assertEqual(cfg["base_url"], "https://shieldmail.alnyro.com")
        self.assertNotIn("google_secret_configured", cfg)

    def test_imap_private_host_blocked(self):
        from scanner.live_inbox import connect_and_fetch_inbox
        result = connect_and_fetch_inbox("user@example.test", "pw",
                                         host="127.0.0.1", port=993, user_id=1)
        self.assertFalse(result["success"])
        result = connect_and_fetch_inbox("user@example.test", "pw",
                                         host="imap.example.test", port=22, user_id=1)
        self.assertFalse(result["success"])

    def test_long_password_register_and_login(self):
        client = app.test_client()
        email = f"r2long-{uuid.uuid4().hex[:8]}@example.test"
        long_pw = "P@ss" + "x" * 120
        self.assertEqual(client.post("/api/auth/register",
                                     json={"email": email, "password": long_pw}).status_code, 200)
        client2 = app.test_client()
        self.assertEqual(client2.post("/api/auth/login",
                                      json={"email": email, "password": long_pw}).status_code, 200)
        self.assertEqual(client2.post("/api/auth/login",
                                      json={"email": email, "password": long_pw + "y"}).status_code, 401)


class LiveBugRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        database.init_db()

    def test_anon_gmail_connect_persists_session_and_mailbox(self):
        """First connect as anon (no ShieldMail session) must persist:
        next request sees logged-in user + connected mailbox."""
        import urllib.parse as _up
        client = app.test_client()
        email = f"anon-{uuid.uuid4().hex[:8]}@example.test"
        token_resp = SimpleNamespace(status_code=200, json=lambda: {
            "access_token": "fixture-access", "refresh_token": "fixture-refresh",
            "expires_in": 3600,
            "scope": "https://www.googleapis.com/auth/gmail.readonly"})
        userinfo_resp = SimpleNamespace(status_code=200, json=lambda: {
            "email": email, "name": "Anon Tester", "id": "gid-fixture", "picture": ""})
        with patch("app.get_google_client_id", return_value="fixture-client-id"), \
             patch("app.get_google_client_secret", return_value="fixture-secret"), \
             patch("requests.post", return_value=token_resp), \
             patch("requests.get", return_value=userinfo_resp), \
             patch("app._sync_user_mailbox", return_value={"success": True, "status": "completed"}):
            login = client.get("/api/auth/google/mailbox/login")
            self.assertEqual(login.status_code, 302)
            state = _up.parse_qs(_up.urlparse(login.headers["Location"]).query)["state"][0]
            self.assertNotEqual(state, "user_anon")
            callback = client.get(f"/api/auth/google/mailbox/callback?code=fixture&state={state}")
            self.assertEqual(callback.status_code, 302)
            self.assertIn("mailbox_connected=gmail", callback.headers["Location"])
            me = client.get("/api/auth/me").get_json()
            self.assertTrue(me["logged_in"], me)
            self.assertEqual(me["user"]["email"], email)
            inbox = client.get("/api/inbox").get_json()
            self.assertTrue(inbox["connected"], inbox)
            self.assertEqual(inbox["mailboxes"][0]["email"], email)
        user = database.get_user_by_email(email)
        if user:
            database.execute_sql("DELETE FROM user_mailboxes WHERE user_id = ?", (user["id"],))
            database.execute_sql("DELETE FROM users WHERE id = ?", (user["id"],))

    def test_stats_and_history_reflect_mailbox_deep_scans(self):
        user = database.create_user(
            email=f"stats-{uuid.uuid4().hex[:8]}@example.test", auth_provider="test")
        try:
            mb_id = database.add_user_mailbox(
                user["id"], "gmail_oauth", "fixture@example.test", '{"access_token": "x"}')
            database.upsert_mailbox_messages(user["id"], mb_id, [
                {"id": "m1", "sender": "NayaPay <service@nayapay.com>",
                 "subject": "Transaction", "risk": 2, "verdict": "Safe"},
                {"id": "m2", "sender": "Phish <p@evil.example>",
                 "subject": "Verify", "risk": 90, "verdict": "High Risk / Phishing"},
            ])
            database.update_mailbox_message_risk(user["id"], "m1", 0, "Safe")
            database.update_mailbox_message_risk(user["id"], "m2", 93, "High Risk / Phishing")
            database.clear_scan_history(user_id=user["id"])
            client = app.test_client()
            with client.session_transaction() as sess:
                sess["user_id"] = user["id"]
                sess["user_email"] = user["email"]
            stats = client.get("/api/stats").get_json()
            self.assertEqual(stats["total_scans"], 2)
            self.assertEqual(stats["safe_count"], 1)
            self.assertEqual(stats["phishing_count"], 1)
            history = client.get("/api/history").get_json()["history"]
            self.assertEqual(len(history), 2)
            self.assertEqual({h["sender"] for h in history},
                             {"NayaPay <service@nayapay.com>", "Phish <p@evil.example>"})
            detail = client.get(f"/api/history/{history[0]['id']}")
            self.assertEqual(detail.status_code, 200)
        finally:
            database.execute_sql("DELETE FROM mailbox_messages WHERE user_id = ?", (user["id"],))
            database.execute_sql("DELETE FROM user_mailboxes WHERE user_id = ?", (user["id"],))
            database.execute_sql("DELETE FROM users WHERE id = ?", (user["id"],))

    def test_scan_result_includes_sender_and_subject(self):
        result = scan(parse_direct_input(
            "NayaPay <service@nayapay.com>", "Transaction Notification", "hello"))
        self.assertEqual(result["sender"], "NayaPay <service@nayapay.com>")
        self.assertEqual(result["subject"], "Transaction Notification")


class Round3RegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        database.init_db()

    def make_user(self):
        return database.create_user(
            email=f"regression-{uuid.uuid4().hex}@example.test", auth_provider="test")

    def drop_user(self, user_id):
        database.clear_scan_history(user_id=user_id)
        database.execute_sql("DELETE FROM trusted_senders WHERE user_id = ?", (user_id,))
        database.execute_sql("DELETE FROM mailbox_messages WHERE user_id = ?", (user_id,))
        database.execute_sql("DELETE FROM user_mailboxes WHERE user_id = ?", (user_id,))
        database.execute_sql("DELETE FROM users WHERE id = ?", (user_id,))

    def test_short_brand_substring_is_not_typosquat(self):
        """'ubl' inside double/public/trouble must not flag UBL impersonation."""
        from scanner.header_rules import check_lookalike_domain
        for domain in ("crypto-double.example", "double.example",
                       "public.example", "trouble.example",
                       "metamask.example", "phase.example"):
            self.assertIsNone(check_lookalike_domain(domain), domain)
        # End-to-end: the live crypto giveaway keeps its scam signals but
        # loses the false UBL typosquat signal.
        result = scan(parse_direct_input(
            "Giveaway <giveaway@crypto-double.example>", "Double your BTC",
            "Send 1 BTC and we will send back 2 BTC. Guaranteed profit, "
            "limited time offer, act now!"))
        self.assertFalse(any(
            i["rule_id"] == "RULE-HDR-SPOOF-10" and "Ubl" in i["description"]
            for i in result["indicators"]), result["indicators"])

    def test_real_typosquats_still_detected(self):
        from scanner.header_rules import check_lookalike_domain
        cases = {
            "paypa1.example": "Paypal",
            "paypa1-secure.example": "Paypal",
            "paypalsecure.example": "Paypal",
            "nayapay-verify.example": "Nayapay",
            "ubl-secure.example": "Ubl",
            "secure-ubl.example": "Ubl",
            "ublsecure.example": "Ubl",
            "ub1-secure.example": "Ubl",
            "hbl-alert.example": "Hbl",
            "dhl-express.example": "Dhl",
            "amazonn.example": "Amazon",
            "arnazon.example": "Amazon",
            "chase-secure.example": "Chase",
        }
        for domain, brand in cases.items():
            info = check_lookalike_domain(domain)
            self.assertIsNotNone(info, domain)
            self.assertEqual(info["target_brand"], brand, domain)
        # Official domains stay clean.
        for domain in ("nayapay.com", "ubl.com.pk", "paypal.com"):
            self.assertIsNone(check_lookalike_domain(domain), domain)

    def test_manual_and_inbox_scans_unified_without_double_count(self):
        """Signed-in manual scan + inbox deep scans: one Log, one set of
        counters, identical before and after a fresh session (reload),
        and a legacy mailbox_sync history row does not double-count."""
        email = f"r3-{uuid.uuid4().hex[:8]}@example.test"
        client = app.test_client()
        self.assertEqual(client.post(
            "/api/auth/register",
            json={"email": email, "password": "secret123"}).status_code, 200)
        user = database.get_user_by_email(email)
        try:
            # Manual scan while signed in.
            with mocked_network():
                res = client.post("/api/scan/direct", json={
                    "sender": "Giveaway <giveaway@crypto-double.example>",
                    "subject": "Double your BTC",
                    "body": "Send 1 BTC and we will send back 2 BTC. "
                            "Guaranteed profit, act now!"})
            self.assertEqual(res.status_code, 200)
            manual_verdict = res.get_json()["verdict"]

            # Two inbox deep scans in mailbox_messages...
            mb_id = database.add_user_mailbox(
                user["id"], "gmail_oauth", email, '{"access_token": "x"}')
            database.upsert_mailbox_messages(user["id"], mb_id, [
                {"id": "r3m1", "sender": "NayaPay <service@nayapay.com>",
                 "subject": "Transaction Notification", "risk": 0,
                 "verdict": "Safe"},
                {"id": "r3m2", "sender": "News <news@example.com>",
                 "subject": "Weekly digest", "risk": 2, "verdict": "Safe"},
            ])
            database.update_mailbox_message_risk(
                user["id"], "r3m1", 0, "Safe")
            database.update_mailbox_message_risk(
                user["id"], "r3m2", 2, "Safe")
            # ...one of which ALSO has a legacy scan_history row, as the
            # deep-scan path writes both. It must be counted once.
            database.save_scan_result(
                sender="NayaPay <service@nayapay.com>",
                subject="Transaction Notification", risk_score=0,
                verdict="Safe", input_type="mailbox_sync",
                technical_score=0, link_score=0, ai_score=0,
                indicators=[], user_id=user["id"])

            def snapshot(c):
                stats = c.get("/api/stats").get_json()
                history = c.get("/api/history").get_json()["history"]
                return stats, history

            stats, history = snapshot(client)
            # 1 manual + 2 inbox = 3, not 4.
            self.assertEqual(stats["total_scans"], 3, stats)
            self.assertEqual(stats["safe_count"], 2, stats)
            self.assertEqual(
                stats["phishing_count"] + stats["suspicious_count"], 1, stats)
            self.assertEqual(len(history), 3, history)
            subjects = [h["subject"] for h in history]
            self.assertIn("Double your BTC", subjects)
            self.assertEqual(subjects.count("Transaction Notification"), 1)
            self.assertIn("Weekly digest", subjects)
            manual_rows = [h for h in history
                           if h["subject"] == "Double your BTC"]
            self.assertEqual(manual_rows[0]["verdict"], manual_verdict)
            self.assertEqual(
                database.get_unified_scan_counts(user["id"])["total"], 3)

            # Simulated reload: brand-new session, same account.
            client2 = app.test_client()
            self.assertEqual(client2.post(
                "/api/auth/login",
                json={"email": email, "password": "secret123"}).status_code, 200)
            stats2, history2 = snapshot(client2)
            self.assertEqual(stats2["total_scans"], stats["total_scans"])
            self.assertEqual(stats2["safe_count"], stats["safe_count"])
            self.assertEqual(
                sorted(h["subject"] for h in history2), sorted(subjects))
        finally:
            database.clear_scan_history(user_id=user["id"])
            database.execute_sql(
                "DELETE FROM mailbox_messages WHERE user_id = ?", (user["id"],))
            database.execute_sql(
                "DELETE FROM user_mailboxes WHERE user_id = ?", (user["id"],))
            database.execute_sql(
                "DELETE FROM users WHERE id = ?", (user["id"],))


    # Round 4: manual scans must survive ephemeral serverless instances.
    def test_manual_scan_uid_and_counters_immediate(self):
        email = f"r4-{uuid.uuid4().hex[:8]}@example.test"
        client = app.test_client()
        self.assertEqual(client.post(
            "/api/auth/register",
            json={"email": email, "password": "secret123"}).status_code, 200)
        user = database.get_user_by_email(email)
        try:
            with mocked_network():
                res = client.post("/api/scan/direct", json={
                    "sender": "Giveaway <giveaway@crypto-double.example>",
                    "subject": "Double your Bitcoin",
                    "body": "Send 1 BTC and we will send back 2 BTC. "
                            "Guaranteed profit, act now!"})
            self.assertEqual(res.status_code, 200)
            result = res.get_json()
            self.assertTrue(result["scan_uid"])
            self.assertTrue(result["scan_date"])
            self.assertTrue(result["history_persisted"])
            # Counters queried immediately after the scan (the live bug
            # left them at 0 while the audit table showed the scan).
            stats = client.get("/api/stats").get_json()
            self.assertEqual(stats["total_scans"], 1, stats)
            self.assertEqual(
                stats["phishing_count"] + stats["suspicious_count"], 1, stats)
            history = client.get("/api/history").get_json()["history"]
            self.assertEqual(len(history), 1, history)
            self.assertEqual(history[0]["scan_uid"], result["scan_uid"])
            self.assertEqual(history[0]["id"], result["scan_id"])
        finally:
            self.drop_user(user["id"])

    def test_stale_session_user_id_resolved_by_email(self):
        """A session cookie from another ephemeral instance may carry a
        numeric user_id that is missing here or belongs to someone else.
        Scan/history/stats must scope by the signed session email."""
        email = f"r4-scope-{uuid.uuid4().hex[:8]}@example.test"
        other = self.make_user()
        client = app.test_client()
        self.assertEqual(client.post(
            "/api/auth/register",
            json={"email": email, "password": "secret123"}).status_code, 200)
        user = database.get_user_by_email(email)
        try:
            # Simulate landing on an instance where this account has a
            # different numeric id: session still carries the other
            # user's id, but the email identifies the real account.
            with client.session_transaction() as sess:
                sess["user_id"] = other["id"]
                sess["user_email"] = email
            with mocked_network():
                res = client.post("/api/scan/direct", json={
                    "sender": "Ahmed <ahmed@company.example>",
                    "subject": "Meeting", "body": "See you tomorrow."})
            self.assertEqual(res.status_code, 200)
            self.assertTrue(res.get_json()["history_persisted"])
            history = client.get("/api/history").get_json()["history"]
            self.assertEqual([h["subject"] for h in history], ["Meeting"])
            self.assertEqual(client.get("/api/stats").get_json()["total_scans"], 1)
            self.assertEqual(
                client.get("/api/auth/me").get_json()["user"]["id"], user["id"])
            # Nothing leaked into the other user's scope.
            self.assertEqual(database.get_unified_scan_history(other["id"]), [])
        finally:
            self.drop_user(user["id"])
            self.drop_user(other["id"])

    def test_local_manual_scan_merge_survives_ephemeral_db(self):
        """Pure merge logic (node): local metadata copy survives a fresh
        server DB, de-duplicates against a durable server row by
        scan_uid, counters never sit at 0, and no body is stored."""
        node = shutil.which("node")
        if not node:
            self.skipTest("node not available")
        result = {
            "scan_id": 7,
            "scan_uid": "uid-crypto-1",
            "scan_date": "2026-12-07T16:50:00Z",
            "sender": "Giveaway <giveaway@crypto-double.example>",
            "subject": "Double your Bitcoin",
            "final_risk_score": 75,
            "verdict": "High Risk / Phishing",
            "action": "Flagged high risk (not moved — read-only mailbox)",
            "input_type": "direct_input",
            "technical_score": 40, "link_score": 0, "ai_score": 85,
            "ai_summary": "Crypto doubling scam.",
            "indicators": [{
                "rule_id": "RULE-CRYPTO-SCAM-21", "type": "Crypto Scam",
                "severity": "Critical", "weight": 45,
                "description": "Crypto giveaway / doubling scam"}],
            "body": "SECRET BODY MUST NOT BE STORED",
            "safe_preview": "SECRET PREVIEW MUST NOT BE STORED",
        }
        script = r"""
const assert = require('assert');
const store = require(process.argv[1]);
const result = JSON.parse(process.argv[2]);
const user = { email: 'Owner@Example.test', id: 3 };
const data = {};
const storage = {
  getItem: k => (k in data ? data[k] : null),
  setItem: (k, v) => { data[k] = String(v); },
  removeItem: k => { delete data[k]; }
};
const record = store.rememberResult(storage, result, user);
assert(record && record.scan_uid === 'uid-crypto-1');
const stored = Object.values(data).join('');
assert(!stored.includes('SECRET BODY'), 'body stored locally');
assert(!stored.includes('SECRET PREVIEW'), 'preview stored locally');
// Owner-scoped: another user on the same browser sees nothing.
assert.deepStrictEqual(store.loadRecords(storage, { email: 'other@example.test' }), []);
const local = store.loadRecords(storage, user);
assert.strictEqual(local.length, 1);

const inbox = [0, 1, 2].map(i => ({
  id: -(i + 1), sender: 'NayaPay <service@nayapay.com>',
  subject: 'Transaction Notification ' + i, final_risk_score: 0,
  verdict: 'Safe', input_type: 'mailbox_sync',
  scan_date: '2026-12-07T16:4' + i + ':00Z', source: 'mailbox'
}));
// Ephemeral instance after reload: server lost the manual row, inbox
// deep scans re-derived from sync. Merged Log/counters keep all 4.
const mergedEphemeral = store.mergeRecords(inbox, local);
assert.strictEqual(mergedEphemeral.length, 4);
assert.deepStrictEqual(store.countsFromRecords(mergedEphemeral),
  { total: 4, phishing: 1, suspicious: 0, safe: 3 });
// Counters from an empty/stale stats instance must not hide the Log.
assert.deepStrictEqual(
  store.mergeCounts({ total: 0, phishing: 0, suspicious: 0, safe: 0 }, mergedEphemeral),
  { total: 4, phishing: 1, suspicious: 0, safe: 3 });
// Durable DB: server row with same scan_uid de-duplicates (not 5).
const durableRow = Object.assign({}, record, {
  id: 7, source: 'scan', indicators: undefined
});
const mergedDurable = store.mergeRecords(inbox.concat([durableRow]), local);
assert.strictEqual(mergedDurable.length, 4);
assert.strictEqual(store.countsFromRecords(mergedDurable).total, 4);
// Round 5: counters EXACTLY equal the visible Log. A larger (or
// smaller) server total from another ephemeral instance must not make
// counters disagree with the rows on screen (live: Total 4 vs 5 rows,
// momentarily 7 vs 1 row).
assert.deepStrictEqual(store.mergeCounts(
  { total: 500, phishing: 10, suspicious: 5, safe: 485 }, mergedDurable),
  { total: 4, phishing: 1, suspicious: 0, safe: 3 });
assert.deepStrictEqual(store.mergeCounts(
  { total: 7, phishing: 1, suspicious: 0, safe: 6 }, mergedEphemeral),
  { total: 4, phishing: 1, suspicious: 0, safe: 3 });
// Daily activity derives from the same visible records only.
const daily = store.mergeDailyActivity(
  { labels: ['Mon','Tue','Wed','Thu','Fri','Sat','Sun'],
    safe: [0,0,0,0,0,0,99], blocked: [0,0,0,0,0,0,99], flagged: [0,0,0,0,0,0,0] },
  mergedEphemeral, 'weekly', '2026-12-07T17:00:00Z');
assert.strictEqual(daily.blocked[daily.blocked.length - 1], 1);
assert.strictEqual(daily.safe[daily.safe.length - 1], 3);

// Round 5 live scenario: 2 manual (crypto phishing + safe) + 3 inbox
// deep scans = Log 5, counters 5/1/0/4, dashboard table latest 4 of
// the same set.
const safeManual = store.recordFromResult({
  scan_uid: 'uid-safe-1', sender: 'Sarah <sarah@company.example>',
  subject: 'Meeting tomorrow', final_risk_score: 0, verdict: 'Safe',
  input_type: 'direct_input', scan_date: '2026-12-07T16:55:00Z',
  indicators: []
}, user);
const liveSet = store.mergeRecords(inbox, local.concat([safeManual]));
const view = store.deriveScanView(liveSet, 4);
assert.strictEqual(view.logRows.length, 5);
assert.strictEqual(view.dashboardRows.length, 4);
assert.deepStrictEqual(view.counts,
  { total: 5, phishing: 1, suspicious: 0, safe: 4 });
assert.deepStrictEqual(view.dashboardRows, view.logRows.slice(0, 4));
// Dashboard table is not a manual-only subset.
assert(view.dashboardRows.some(r => r.source === 'mailbox'));

// Cached merged Log survives an ephemeral subset response: server
// returns only the 3 inbox rows (manual rows lost) and counters/Log
// still agree at 5 instead of dropping.
assert.strictEqual(store.cacheRecords(storage, user, liveSet), true);
const cached = store.loadCachedRecords(storage, user);
assert.strictEqual(cached.length, 5);
assert(!JSON.stringify(cached).includes('SECRET'), 'body cached');
const afterSubset = store.mergeRecords(inbox.concat(cached), local);
const viewAfter = store.deriveScanView(afterSubset, 4);
assert.strictEqual(viewAfter.logRows.length, 5);
assert.deepStrictEqual(viewAfter.counts,
  { total: 5, phishing: 1, suspicious: 0, safe: 4 });
// Same inbox deep scan as scan_history row + cached mailbox row = once.
const inboxAsScanRow = {
  id: 42, sender: inbox[0].sender, subject: inbox[0].subject,
  final_risk_score: 2, verdict: 'Safe', input_type: 'mailbox_sync',
  scan_date: inbox[0].scan_date, source: 'scan'
};
const deduped = store.mergeRecords([inboxAsScanRow].concat(cached), local);
assert.strictEqual(store.deriveScanView(deduped, 4).logRows.length, 5);
// Cache is owner-scoped.
assert.deepStrictEqual(
  store.loadCachedRecords(storage, { email: 'other@example.test' }), []);
// Clear removes manual fallback AND cached Log.
store.clearRecords(storage, user);
assert.deepStrictEqual(store.loadRecords(storage, user), []);
assert.deepStrictEqual(store.loadCachedRecords(storage, user), []);
console.log('manual-scan-store ok');
"""
        store_path = str(Path(__file__).with_name("static") / "js" / "manual-scan-store.js")
        proc = subprocess.run(
            [node, "-e", script, store_path, json.dumps(result)],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("manual-scan-store ok", proc.stdout)

    def test_frontend_manual_scan_wiring(self):
        root = Path(__file__).parent
        index = (root / "index.html").read_text()
        template = (root / "templates" / "index.html").read_text()
        self.assertEqual(index, template)
        self.assertIn('/static/js/manual-scan-store.js', index)
        # Both manual entry points persist locally and refresh counters.
        self.assertGreaterEqual(index.count("rememberManualScan("), 3)
        self.assertGreaterEqual(index.count("refreshHistoryAndStats()"), 4)
        self.assertIn("store.clearRecords(localStorage, state.user)", index)
        self.assertIn("applyMergedHistory([])", index)
        # Round 5: one derivation for counters/table/Log on every path.
        self.assertIn("store.deriveScanView(state.history || [], 4)", index)
        self.assertIn("scanView().counts", index)
        self.assertIn("scanView().dashboardRows", index)
        self.assertIn("scanView().logRows", index)
        self.assertNotIn("store.mergeCounts(", index)
        self.assertNotIn("store.mergeDailyActivity(", index)
        # Cached merged Log merged back in + saved on every apply.
        self.assertIn("store.loadCachedRecords(localStorage, state.user)", index)
        self.assertIn("store.cacheRecords(localStorage, state.user, state.history)", index)
        # Log rows (and dashboard rows) open the explanation view.
        # IDs travel in data attributes: JSON.stringify inside a
        # double-quoted onclick broke the attribute and clicks threw
        # "Unexpected end of input" live (round 6).
        self.assertGreaterEqual(
            index.count('data-history-id="${escapeHtml(String('), 3)
        self.assertGreaterEqual(
            index.count('inspectHistoryItem(this.dataset.historyId)'), 3)
        self.assertNotIn('inspectHistoryItem(${JSON.stringify', index)
        self.assertIn("renderStoredHistoryItem(local)", index)
        # Sync + navigation refresh history and stats together.
        self.assertGreaterEqual(index.count("refreshHistoryAndStats()"), 6)

    def test_guest_manual_scan_creates_no_orphan_rows(self):
        before = database.execute_sql(
            "SELECT COUNT(*) AS c FROM scan_history WHERE user_id IS NULL",
            fetchone=True)["c"]
        guest = app.test_client()
        with mocked_network():
            res = guest.post("/api/scan/direct", json={
                "sender": "Ahmed <ahmed@company.example>",
                "subject": "Meeting", "body": "See you tomorrow."})
        self.assertEqual(res.status_code, 200)
        after = database.execute_sql(
            "SELECT COUNT(*) AS c FROM scan_history WHERE user_id IS NULL",
            fetchone=True)["c"]
        self.assertEqual(after, before)
        self.assertEqual(guest.get("/api/history").get_json()["history"], [])
        self.assertEqual(guest.get("/api/stats").get_json()["total_scans"], 0)

class Round6RegressionTests(unittest.TestCase):
    """Explanation clicks, inbox deep-scan de-duplication, timestamps."""

    @classmethod
    def setUpClass(cls):
        database.init_db()

    def make_user(self):
        return database.create_user(
            email=f"r6-{uuid.uuid4().hex}@example.test", auth_provider="test")

    def drop_user(self, user_id):
        database.clear_scan_history(user_id=user_id)
        database.execute_sql(
            "DELETE FROM mailbox_messages WHERE user_id = ?", (user_id,))
        database.execute_sql(
            "DELETE FROM user_mailboxes WHERE user_id = ?", (user_id,))
        database.execute_sql("DELETE FROM users WHERE id = ?", (user_id,))

    def test_mailbox_resync_never_duplicates_log_rows(self):
        user = self.make_user()
        try:
            mb_id = database.add_user_mailbox(
                user["id"], "gmail_oauth", "r6@example.test",
                '{"access_token": "x"}')
            alerts = [
                {"id": "gmail_alert_a",
                 "sender": "Google <no-reply@accounts.google.com>",
                 "subject": "Security alert", "risk": 1, "verdict": "Safe",
                 "date": "Mon, 07 Dec 2026 16:40:00 +0000",
                 "message_id": "<alert-a@google.com>"},
                {"id": "gmail_alert_b",
                 "sender": "Google <no-reply@accounts.google.com>",
                 "subject": "Security alert", "risk": 1, "verdict": "Safe",
                 "date": "Mon, 07 Dec 2026 16:45:00 +0000",
                 "message_id": "<alert-b@google.com>"},
                {"id": "gmail_nayapay_1",
                 "sender": "NayaPay <service@nayapay.com>",
                 "subject": "Transaction Notification", "risk": 0,
                 "verdict": "Safe",
                 "date": "Mon, 07 Dec 2026 16:50:00 +0000",
                 "message_id": "<naya-1@nayapay.com>"},
            ]
            # Three sync/deep-scan rounds over the same mailbox, as on
            # reload with an ephemeral instance re-scanning everything.
            for round_no in range(3):
                database.upsert_mailbox_messages(user["id"], mb_id, alerts)
                for alert in alerts:
                    parsed = nayapay_parsed()
                    parsed.sender_display_name = alert["sender"].split(" <")[0]
                    parsed.sender_address = alert["sender"].split("<")[1][:-1]
                    parsed.subject = alert["subject"]
                    parsed.input_type = "mailbox_sync"
                    parsed.external_message_id = alert["id"]
                    parsed.message_id = alert["message_id"].strip("<>")
                    parsed.date = alert["date"]
                    result = scan(parsed, user_id=user["id"], save=True)
                    self.assertEqual(
                        result["scan_uid"],
                        database.mailbox_scan_uid(user["id"], alert["id"]))
                    database.update_mailbox_message_risk(
                        user["id"], alert["id"],
                        result["final_risk_score"], result["verdict"])
            history = database.get_unified_scan_history(user["id"], limit=None)
            self.assertEqual(len(history), 3, history)
            self.assertEqual(
                [h["subject"] for h in history].count("Security alert"), 2)
            self.assertEqual(
                [h["subject"] for h in history].count(
                    "Transaction Notification"), 1)
            self.assertEqual(
                database.get_unified_scan_counts(user["id"])["total"], 3)
            # Every emitted timestamp is unambiguous ISO-8601 UTC.
            for row in history:
                self.assertTrue(row["scan_date"].endswith("Z"), row)
                self.assertTrue(row["message_date"].endswith("Z"), row)
                self.assertTrue(row["external_message_id"], row)
        finally:
            self.drop_user(user["id"])

    def test_legacy_duplicate_batches_collapse_distinct_alerts_survive(self):
        user = self.make_user()
        try:
            # Pre-identity rows appended once per sync as a batch:
            # two same-subject alerts, then both again 30 min later,
            # plus a duplicated NayaPay row.
            batches = [
                ("2026-12-07 16:40:00", "2026-12-07 16:40:20",
                 "2026-12-07 16:41:00"),
                ("2026-12-07 17:10:00", "2026-12-07 17:10:20",
                 "2026-12-07 17:11:00"),
            ]
            for alert_a, alert_b, naya in batches:
                for sender, subject, when in (
                        ("Google <no-reply@accounts.google.com>",
                         "Security alert", alert_a),
                        ("Google <no-reply@accounts.google.com>",
                         "Security alert", alert_b),
                        ("NayaPay <service@nayapay.com>",
                         "Transaction Notification", naya)):
                    database.save_scan_result(
                        sender=sender, subject=subject, risk_score=1,
                        verdict="Safe", input_type="mailbox_sync",
                        technical_score=0, link_score=0, ai_score=0,
                        indicators=[], user_id=user["id"], scan_date=when)
            history = database.get_unified_scan_history(user["id"], limit=None)
            self.assertEqual(len(history), 3, history)
            self.assertEqual(
                [h["subject"] for h in history].count("Security alert"), 2)
            # Naive UTC scan_dates are emitted with Z, sorted by instant.
            self.assertTrue(all(h["scan_date"].endswith("Z") for h in history))
            epochs = [database.parse_timestamp(h["scan_date"]).timestamp()
                      for h in history]
            self.assertEqual(epochs, sorted(epochs, reverse=True))
        finally:
            self.drop_user(user["id"])

    def test_timestamp_normalization(self):
        self.assertEqual(
            database.normalize_timestamp("2026-12-07 17:01:00"),
            "2026-12-07T17:01:00Z")
        self.assertEqual(
            database.normalize_timestamp("2026-12-07T22:01:00+05:00"),
            "2026-12-07T17:01:00Z")
        self.assertEqual(
            database.normalize_timestamp("Mon, 07 Dec 2026 17:01:00 +0000"),
            "2026-12-07T17:01:00Z")
        self.assertIsNone(database.normalize_timestamp("Recent"))

    def test_browser_log_and_dashboard_clicks_open_explanation(self):
        """Real headless-browser click test (round 6): the old inline
        onclick quoting threw 'Unexpected end of input' and no row —
        Log, subject cell, NayaPay row, dashboard Inspect — opened
        anything, while string-matching tests passed."""
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            for candidate in glob.glob(os.path.expanduser(
                    "~/.local/lib/python*/site-packages")):
                if candidate not in sys.path:
                    sys.path.append(candidate)
            try:
                from playwright.sync_api import sync_playwright
            except ImportError:
                self.skipTest("playwright not available")
        chrome = (os.environ.get("SHIELDMAIL_CHROME")
                  or "/opt/hatch/bin/hatch-chromium-sandbox")
        if not os.path.exists(chrome):
            chrome = (shutil.which("chromium") or shutil.which("google-chrome")
                      or shutil.which("chromium-browser"))
        if not chrome:
            self.skipTest("no chromium executable available")

        root = Path(__file__).parent
        user = {"id": 1, "email": "tester@example.test", "name": "Tester"}
        history = [
            {"id": 42, "scan_uid": "server-uid-42",
             "sender": "PayPal <support@paypa1.example>",
             "subject": "Verify now", "final_risk_score": 93,
             "verdict": "High Risk / Phishing", "input_type": "direct",
             "scan_date": "2026-12-07T17:00:00Z", "source": "scan",
             "action": "Flagged",
             "indicators": [{"rule_id": "RULE-X", "type": "Brand Impersonation",
                             "severity": "High", "weight": 35,
                             "description": "Lookalike domain"}],
             "ai_summary": "Phishing explanation",
             "technical_score": 80, "link_score": 70, "ai_score": 90},
            {"id": -7, "scan_uid": "mailbox-uid-naya",
             "external_message_id": "gmail_naya_1",
             "message_id": "naya-1@nayapay.com",
             "message_date": "2026-12-07T16:50:00Z",
             "sender": "NayaPay <service@nayapay.com>",
             "subject": "Transaction Notification", "final_risk_score": 0,
             "verdict": "Safe", "input_type": "mailbox_sync",
             # Naive UTC from an older server row: must display 10:01 PM PKT.
             "scan_date": "2026-12-07 17:01:00", "source": "mailbox",
             "action": "Allowed", "indicators": [], "ai_summary": "",
             "technical_score": 0, "link_score": 0, "ai_score": 0},
            {"id": -8, "scan_uid": "mailbox-uid-alert-a",
             "external_message_id": "gmail_alert_a",
             "message_date": "2026-12-07T16:40:00Z",
             "sender": "Google <no-reply@accounts.google.com>",
             "subject": "Security alert", "final_risk_score": 1,
             "verdict": "Safe", "input_type": "mailbox_sync",
             "scan_date": "2026-12-07T16:58:00Z", "source": "mailbox",
             "action": "Allowed", "indicators": [], "ai_summary": "",
             "technical_score": 0, "link_score": 0, "ai_score": 0},
            {"id": -9, "scan_uid": "mailbox-uid-alert-b",
             "external_message_id": "gmail_alert_b",
             "message_date": "2026-12-07T16:45:00Z",
             "sender": "Google <no-reply@accounts.google.com>",
             "subject": "Security alert", "final_risk_score": 1,
             "verdict": "Safe", "input_type": "mailbox_sync",
             "scan_date": "2026-12-07T16:59:00Z", "source": "mailbox",
             "action": "Allowed", "indicators": [], "ai_summary": "",
             "technical_score": 0, "link_score": 0, "ai_score": 0},
            # Duplicate of alert A from a later re-sync: must collapse.
            {"id": 99, "scan_uid": "dup-alert-a",
             "external_message_id": "gmail_alert_a",
             "message_date": "2026-12-07T16:40:00Z",
             "sender": "Google <no-reply@accounts.google.com>",
             "subject": "Security alert", "final_risk_score": 1,
             "verdict": "Safe", "input_type": "mailbox_sync",
             "scan_date": "2026-12-07T17:20:00Z", "source": "scan",
             "action": "Allowed", "indicators": [], "ai_summary": "",
             "technical_score": 0, "link_score": 0, "ai_score": 0},
        ]
        manual = [{
            "id": "local:manual-uid", "scan_uid": "manual-uid",
            "server_scan_id": None, "owner": "email:tester@example.test",
            "sender": "Crypto <giveaway@crypto-double.example>",
            "subject": "Double your Bitcoin", "final_risk_score": 75,
            "verdict": "High Risk / Phishing", "action": "Flagged",
            "input_type": "direct", "scan_date": "2026-12-07T17:02:00Z",
            "technical_score": 10, "link_score": 0, "ai_score": 85,
            "ai_summary": "Crypto scam explanation",
            "indicators": [{"rule_id": "RULE-CRYPTO-SCAM-21",
                            "type": "Crypto Scam", "severity": "Critical",
                            "weight": 45, "description": "Doubling scam"}],
            "source": "manual_local"}]
        # Pre-fix cached duplicates: legacy rows with no identity.
        cached = []
        for batch in ("2026-12-07 16:40:00", "2026-12-07 17:10:00"):
            for subject, sender in (
                    ("Security alert", "Google <no-reply@accounts.google.com>"),
                    ("Security alert", "Google <no-reply@accounts.google.com>"),
                    ("Transaction Notification", "NayaPay <service@nayapay.com>")):
                cached.append({
                    "id": f"legacy-{len(cached)}",
                    "scan_uid": f"row:mailbox:{len(cached)}",
                    "owner": "email:tester@example.test", "sender": sender,
                    "subject": subject, "final_risk_score": 1,
                    "verdict": "Safe", "action": "Allowed",
                    "input_type": "mailbox_sync", "scan_date": batch,
                    "source": "mailbox", "indicators": []})

        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                headless=True, executable_path=chrome, args=["--no-sandbox"])
            try:
                page = browser.new_page(timezone_id="Asia/Karachi")
                errors = []
                page.on("pageerror", lambda e: errors.append(str(e)))
                page.add_init_script(
                    "localStorage.setItem('shieldmail_user', %s);"
                    "localStorage.setItem("
                    "'shieldmail_manual_scans_v1:email:tester@example.test', %s);"
                    "localStorage.setItem("
                    "'shieldmail_scan_history_cache_v1:email:tester@example.test', %s);"
                    % (json.dumps(json.dumps(user)),
                       json.dumps(json.dumps(manual)),
                       json.dumps(json.dumps(cached))))

                def route(request_route):
                    url = request_route.request.url
                    if "/api/auth/me" in url:
                        data = {"logged_in": True, "user": user}
                    elif "/api/auth/config" in url:
                        data = {}
                    elif "/api/history/" in url:
                        data = dict(history[0], reply_to="", clean_preview="",
                                    scores={"technical": 80,
                                            "link_attachment": 70,
                                            "ai_intent": 90})
                    elif "/api/history" in url:
                        data = {"history": history}
                    elif "/api/stats" in url:
                        data = {"total_scans": 5, "phishing_count": 2,
                                "suspicious_count": 0, "safe_count": 3,
                                "top_indicators": []}
                    elif "/api/inbox" in url:
                        data = {"connected": True,
                                "mailboxes": [{"email": user["email"],
                                               "provider": "gmail_oauth"}],
                                "emails": [], "sync_status": {}}
                    elif "/api/domains" in url:
                        data = {"domains": []}
                    elif "/api/allowlist" in url:
                        data = {"allowlist": []}
                    elif "shieldmail.test" in url:
                        from urllib.parse import urlparse
                        path = urlparse(url).path.lstrip("/") or "index.html"
                        file_path = root / path
                        if file_path.is_file():
                            content_type = (
                                "text/html" if path.endswith(".html") else
                                "application/javascript"
                                if path.endswith(".js") else "text/plain")
                            request_route.fulfill(
                                status=200, content_type=content_type,
                                body=file_path.read_bytes())
                        else:
                            request_route.fulfill(status=404, body="not found")
                        return
                    else:
                        request_route.abort()
                        return
                    request_route.fulfill(
                        status=200, content_type="application/json",
                        body=json.dumps(data))

                page.route("**/*", route)
                page.goto("http://shieldmail.test/index.html",
                          wait_until="domcontentloaded")
                page.wait_for_timeout(1500)

                # 1 manual + 1 server + NayaPay + 2 alerts = 5 rows;
                # identity duplicate + cached legacy duplicates collapsed.
                page.evaluate("switchView('history')")
                page.wait_for_timeout(500)
                rows = page.locator("#history-tbody tr")
                self.assertEqual(rows.count(), 5, rows.all_inner_texts())
                log_text = page.locator("#history-tbody").inner_text()
                self.assertEqual(log_text.count("Security alert"), 2)
                self.assertEqual(log_text.count("Transaction Notification"), 1)
                # Naive-UTC inbox row and ISO manual row both show PKT.
                self.assertIn("10:01 PM", log_text)
                self.assertIn("10:02 PM", log_text)
                subjects = [rows.nth(i).locator("td").nth(2).inner_text()
                            for i in range(rows.count())]
                self.assertEqual(subjects[:3], [
                    "Double your Bitcoin", "Transaction Notification",
                    "Verify now"], subjects)

                def assert_explanation(subject, signal=None):
                    self.assertFalse(page.locator("#view-scanner").evaluate(
                        "e => e.classList.contains('hidden')"))
                    self.assertEqual(
                        page.locator("#res-title").inner_text(), subject)
                    self.assertFalse(page.locator("#result-active").evaluate(
                        "e => e.classList.contains('hidden')"))
                    if signal:
                        self.assertIn(
                            signal,
                            page.locator("#subtab-content").inner_text())

                # Dashboard Inspect button (manual local-only row).
                page.evaluate("switchView('dashboard')")
                page.wait_for_timeout(300)
                page.locator(
                    "#dash-threats-tbody tr:first-child button").click()
                page.wait_for_timeout(500)
                assert_explanation("Double your Bitcoin", "RULE-CRYPTO-SCAM-21")

                # Dashboard row subject cell (server row).
                page.evaluate("switchView('dashboard')")
                page.wait_for_timeout(300)
                page.locator("#dash-threats-tbody tr", has_text="Verify now") \
                    .first.locator("td").nth(1).click()
                page.wait_for_timeout(700)
                assert_explanation("Verify now", "Brand Impersonation")

                # Log row: NayaPay inbox row subject cell.
                page.evaluate("switchView('history')")
                page.wait_for_timeout(300)
                page.locator("#history-tbody tr",
                             has_text="Transaction Notification") \
                    .first.locator("td").nth(2).click()
                page.wait_for_timeout(500)
                assert_explanation("Transaction Notification")

                # Log row: manual local-only row.
                page.evaluate("switchView('history')")
                page.wait_for_timeout(300)
                page.locator("#history-tbody tr",
                             has_text="Double your Bitcoin") \
                    .first.locator("td").nth(2).click()
                page.wait_for_timeout(500)
                assert_explanation("Double your Bitcoin", "RULE-CRYPTO-SCAM-21")

                self.assertFalse(
                    [e for e in errors if "Unexpected end of input" in e],
                    errors)
            finally:
                browser.close()



class ScamCheckerTests(unittest.TestCase):
    """Universal Scam Checker (WhatsApp/SMS/link/number) + Roman Urdu."""

    @classmethod
    def setUpClass(cls):
        database.init_db()
        cls.client = app.test_client()

    def check(self, text):
        from scanner.scam_checker import analyze_scam_input
        with mocked_network():
            return analyze_scam_input(text)

    def rule_ids(self, result):
        return {i["rule_id"] for i in result["indicators"]}

    def test_pakistan_scam_patterns(self):
        cases = [
            ("JazzCash: apka account band ho jayega, OTP batain",
             "RULE-PK-OTP-30", 70),
            ("EasyPaisa account verify karain warna band ho jayega",
             "RULE-PK-WALLET-31", 31),
            ("HBL: Your bank account has been blocked, verify now",
             "RULE-PK-BANKBLOCK-32", 31),
            ("Mubarak ho BISP se Rs 25000 inaam jeeta hai, processing fee bhejain",
             "RULE-PK-PRIZE-33", 70),
            ("Your parcel is held at customs, pay delivery fee to release",
             "RULE-PK-PARCEL-34", 31),
            ("Ghar bethay online job, rozana 5000 kamao, task earning, registration fee 500",
             "RULE-PK-JOB-35", 31),
            ("Investment plan: paisay double, 100% profit guarantee",
             "RULE-PK-INVEST-36", 70),
            ("Ami mein mushkil mein hoon, ye mera naya number hai, paisay bhej do",
             "RULE-PK-FAMILY-37", 70),
            ("PTA: Apki SIM band ho jayegi, SIM re-verification ke liye link kholain",
             "RULE-PK-SIM-38", 31),
            ("Bijli ka bill jama na karaya to connection kat diya jayega, abhi pay karain",
             "RULE-PK-BILL-39", 31),
        ]
        for text, rule, floor in cases:
            with self.subTest(text=text):
                result = self.check(text)
                self.assertIn(rule, self.rule_ids(result))
                self.assertGreaterEqual(result["final_risk_score"], floor)
                self.assertTrue(result["actions_ur"])
                self.assertIn("ShieldMail", result["share_text_ur"])

    def test_legit_messages_stay_safe(self):
        for text in [
            "NayaPay: Rs 5,000 received from Ahmed. Your balance is Rs 12,300. "
            "Kabhi apna OTP share na karain.",
            "HBL Alert: PKR 2,000 debited. Available balance PKR 40,000. "
            "Never share your PIN.",
            "Ami kal ghar aa raha hoon, khana bana lena, theek hai?",
            "Your parcel has been delivered. Thank you for shopping with us.",
            "Assalamualaikum, meeting kal 10 baje hai, please time par aana.",
        ]:
            with self.subTest(text=text):
                result = self.check(text)
                self.assertLessEqual(result["final_risk_score"], 30)
                self.assertEqual(result["verdict"], "Safe")

    def test_link_only_inputs(self):
        official = self.check("https://www.nayapay.com")
        self.assertEqual(official["input_kind"], "link")
        self.assertLessEqual(official["final_risk_score"], 10)
        short = self.check("bit.ly/free-inaam")
        self.assertEqual(short["input_kind"], "link")
        self.assertGreaterEqual(short["final_risk_score"], 31)
        lookalike = self.check("https://jazzcash-verify.xyz/login")
        self.assertGreaterEqual(lookalike["final_risk_score"], 70)

    def test_phone_number_heuristics_never_claim_safe(self):
        mobile = self.check("03001234567")
        self.assertEqual(mobile["input_kind"], "phone")
        self.assertGreaterEqual(mobile["final_risk_score"], 31)
        self.assertIn("RULE-PK-PHONE-42", self.rule_ids(mobile))
        premium = self.check("0900123456")
        self.assertGreaterEqual(premium["final_risk_score"], 60)
        short_code = self.check("12345")
        self.assertEqual(short_code["input_kind"], "phone")
        self.assertGreaterEqual(short_code["final_risk_score"], 31)

    def test_guest_endpoint_and_rate_limit(self):
        ip = {"REMOTE_ADDR": f"203.0.113.{uuid.uuid4().int % 200 + 1}"}
        with mocked_network():
            res = self.client.post(
                "/api/scam-check",
                json={"text": "BISP inaam jeeta hai fee bhejain"},
                environ_base=ip)
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertGreaterEqual(data["final_risk_score"], 70)
        self.assertIn("scam", data["verdict_ur"])
        self.assertFalse(data["history_persisted"])
        # Empty input rejected.
        self.assertEqual(self.client.post(
            "/api/scam-check", json={"text": "  "},
            environ_base=ip).status_code, 400)
        # Guest limit: 20 per 10 minutes per IP.
        limited_ip = {"REMOTE_ADDR": f"198.51.100.{uuid.uuid4().int % 200 + 1}"}
        with mocked_network():
            codes = [self.client.post(
                "/api/scam-check", json={"text": "03001234567"},
                environ_base=limited_ip).status_code for _ in range(21)]
        self.assertEqual(codes[:20], [200] * 20)
        self.assertEqual(codes[20], 429)

    def test_signed_in_result_saves_to_log(self):
        user = database.create_user(
            email=f"scam-{uuid.uuid4().hex}@example.test", auth_provider="test")
        try:
            with self.client.session_transaction() as sess:
                sess["user_id"] = user["id"]
            with mocked_network():
                res = self.client.post(
                    "/api/scam-check",
                    json={"text": "Ami mein mushkil mein hoon paisay bhej do"})
            self.assertEqual(res.status_code, 200)
            data = res.get_json()
            self.assertTrue(data["history_persisted"])
            history = database.get_scan_history(user_id=user["id"])
            self.assertTrue(any(
                h.get("input_type") == "scam_checker" for h in history))
        finally:
            with self.client.session_transaction() as sess:
                sess.clear()
            database.clear_scan_history(user_id=user["id"])
            database.execute_sql(
                "DELETE FROM users WHERE id = ?", (user["id"],))

    def test_ui_sections_present_and_copies_identical(self):
        root = Path(__file__).parent
        html = (root / "index.html").read_text()
        self.assertEqual(html, (root / "templates" / "index.html").read_text())
        for marker in ['id="view-scam"', 'id="scam-input"',
                       'id="run-scam-btn"', 'id="lang-toggle"',
                       "Roman Urdu", 'id="view-pricing"', "Rs 375",
                       "Rs 1,125", "25% OFF", "Meezan Bank",
                       "04170114877619", 'id="view-admin"', "Admin Panel",
                       'id="weekly-summary-text"',
                       "Ye message scam hai ya nahi",
                       "WhatsApp Warning Copy"]:
            self.assertIn(marker, html)

    def test_browser_scam_checker_flow_and_urdu_toggle(self):
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            for candidate in glob.glob(os.path.expanduser(
                    "~/.local/lib/python*/site-packages")):
                if candidate not in sys.path:
                    sys.path.append(candidate)
            try:
                from playwright.sync_api import sync_playwright
            except ImportError:
                self.skipTest("playwright not available")
        chrome = (os.environ.get("SHIELDMAIL_CHROME")
                  or "/opt/hatch/bin/hatch-chromium-sandbox")
        if not os.path.exists(chrome):
            chrome = (shutil.which("chromium") or shutil.which("google-chrome")
                      or shutil.which("chromium-browser"))
        if not chrome:
            self.skipTest("no chromium executable available")

        canned = {
            "input_kind": "message", "final_risk_score": 95,
            "verdict": "High Risk / Phishing",
            "verdict_en": "High Risk — likely a scam",
            "verdict_ur": "Zyada khatra — ye scam lagta hai",
            "indicators": [{
                "rule_id": "RULE-PK-OTP-30", "type": "OTP / PIN Request",
                "type_ur": "OTP / PIN maanga gaya",
                "severity": "Critical", "weight": 40,
                "description": "Asks for OTP.",
                "description_ur": "OTP maanga gaya hai."}],
            "actions_en": ["Do not share OTP."],
            "actions_ur": ["OTP bilkul na batayen."],
            "share_text_ur": "ShieldMail warning: 95% khatra. OTP na batayen.",
            "links": [], "history_persisted": False,
        }
        root = Path(__file__).parent
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                headless=True, executable_path=chrome, args=["--no-sandbox"])
            try:
                context = browser.new_context(
                    timezone_id="Asia/Karachi",
                    permissions=["clipboard-read", "clipboard-write"])
                page = context.new_page()
                errors = []
                page.on("pageerror", lambda e: errors.append(str(e)))

                def route_handler(route):
                    if "/api/scam-check" in route.request.url:
                        route.fulfill(status=200,
                                      content_type="application/json",
                                      body=json.dumps(canned))
                    else:
                        route.fulfill(status=200,
                                      content_type="application/json",
                                      body="{}")
                page.route("**/api/**", route_handler)
                page.goto((root / "index.html").as_uri())
                page.wait_for_timeout(600)
                page.locator('[data-nav="scam"]').first.click()
                page.wait_for_timeout(300)
                self.assertFalse(page.locator("#view-scam").evaluate(
                    "e => e.classList.contains('hidden')"))
                page.fill("#scam-input",
                          "JazzCash account band ho jayega OTP batain")
                page.click("#run-scam-btn")
                page.wait_for_timeout(500)
                result_text = page.locator("#scam-result-active").inner_text()
                self.assertIn("95%", result_text)
                self.assertIn("High Risk", result_text)
                # Roman Urdu toggle re-renders verdict + actions.
                page.select_option("#lang-toggle", "ur")
                page.wait_for_timeout(300)
                urdu_text = page.locator("#scam-result-active").inner_text()
                self.assertIn("Zyada khatra", urdu_text)
                self.assertIn("Kya karna chahiye", urdu_text)
                self.assertIn("OTP bilkul na batayen", urdu_text)
                self.assertEqual(page.evaluate(
                    "localStorage.getItem('shieldmail-lang')"), "ur")
                # Share warning copies Roman Urdu text.
                page.click("#scam-share-btn")
                page.wait_for_timeout(300)
                clip = page.evaluate("navigator.clipboard.readText()")
                self.assertIn("ShieldMail warning", clip)
                # Pricing section renders with honest payment note.
                page.evaluate("switchView('pricing')")
                page.wait_for_timeout(300)
                pricing = page.locator("#view-pricing").inner_text()
                self.assertIn("Rs 375", pricing)
                self.assertIn("Rs 1,125", pricing)
                self.assertIn("04170114877619", pricing)
                self.assertFalse(
                    [e for e in errors if "Unexpected" in e], errors)
            finally:
                browser.close()


class CoursePlatformFalsePositiveTests(unittest.TestCase):
    """2026-12-07 live finding: Johns Hopkins University course
    marketing from learn.mygreatlearning.com showed 75% High Risk
    with Glass-Box Signals (0), Header 70 / Links 0 / AI 15.

    Root causes: any Reply-To domain != exact sender domain was
    confirmed spoofing (+70, override floor ~75) even for the same
    registrable domain, and history/cache rows kept score/sub-scores
    while dropping named indicators.
    """

    BODY = (
        "Explore the AI Engineering programme from Johns Hopkins "
        "University, delivered with Great Learning. Learn machine "
        "learning, deep learning and generative AI with expert "
        "faculty and hands-on projects. View the curriculum and "
        "upcoming cohort dates: "
        "https://www.mygreatlearning.com/ai-engineering "
        "No prior application fee. Talk to our admissions team to "
        "learn more.")

    @classmethod
    def setUpClass(cls):
        database.init_db()
        cls.client = app.test_client()

    def make_user(self):
        return database.create_user(
            email=f"course-{uuid.uuid4().hex}@example.test",
            auth_provider="test")

    def drop_user(self, user_id):
        database.clear_scan_history(user_id=user_id)
        database.execute_sql(
            "DELETE FROM mailbox_messages WHERE user_id = ?", (user_id,))
        database.execute_sql("DELETE FROM users WHERE id = ?", (user_id,))

    def legit_parsed(self, reply_to="admissions@mygreatlearning.com",
                     headers=None):
        parsed = parse_direct_input(
            "Johns Hopkins University "
            "<programs@learn.mygreatlearning.com>",
            "AI Engineering Programme | Johns Hopkins University",
            self.BODY, reply_to=reply_to)
        parsed.headers = {"From": "x"} if headers is None else headers
        return parsed

    def test_legit_course_platform_marketing_not_high_risk(self):
        # Exact live shape: university display name, platform
        # subdomain sender, Reply-To on the parent domain, marketing
        # content, clean links, no auth headers supplied.
        result = scan(self.legit_parsed())
        self.assertLessEqual(result["final_risk_score"], 30)
        self.assertEqual(result["verdict"], "Safe")
        self.assertFalse(result["override_applied"])
        self.assertEqual(result["spf_status"], "NOT PROVIDED")
        # Missing auth is unknown (zero weight), never a failure.
        auth = [i for i in result["indicators"]
                if i["rule_id"] == "RULE-AUTH-MISSING-19"]
        self.assertTrue(auth)
        self.assertEqual(auth[0]["weight"], 0)
        self.assertFalse(any(
            i["severity"] in ("Critical", "High")
            for i in result["indicators"]))

    def test_legit_snippet_scan_missing_auth_is_unknown(self):
        # Snippet-only scan: no headers at all.
        result = scan(self.legit_parsed(headers={}))
        self.assertLessEqual(result["final_risk_score"], 30)
        self.assertEqual(result["verdict"], "Safe")
        self.assertEqual(result["technical_score"], 0)

    def test_unrelated_reply_to_alone_not_high_risk(self):
        result = scan(self.legit_parsed(
            reply_to="admissions@greatlearning.example"))
        self.assertLess(result["final_risk_score"], 70)
        self.assertFalse(result["override_applied"])
        named = [i for i in result["indicators"]
                 if i["type"] == "Reply-To Domain Differs"]
        self.assertTrue(named)
        self.assertEqual(named[0]["severity"], "Medium")

    def test_malicious_university_variant_still_high_risk(self):
        parsed = parse_direct_input(
            "Johns Hopkins University "
            "<programs@learn.mygreatlearning.com>",
            "Urgent: verify your Johns Hopkins account",
            "Your Johns Hopkins account will be suspended. Enter "
            "your password and pay the verification fee immediately "
            "at https://jhu-verify.example/login and reply with "
            "your OTP.",
            reply_to="help@gmail.com")
        parsed.headers = {"From": "x"}
        result = scan(parsed)
        self.assertGreaterEqual(result["final_risk_score"], 70)
        self.assertEqual(result["verdict"], "High Risk / Phishing")
        self.assertTrue(any(
            i["severity"] in ("Critical", "High")
            for i in result["indicators"]))
        self.assertTrue(any(
            "Credential" in i["type"] for i in result["indicators"]))

    def test_history_row_keeps_named_signals(self):
        user = self.make_user()
        try:
            result = scan(paypal_parsed(), user_id=user["id"], save=True)
            self.assertGreaterEqual(result["final_risk_score"], 70)
            rows = database.get_unified_scan_history(user["id"])
            row = next(r for r in rows
                       if r.get("scan_uid") == result["scan_uid"])
            self.assertTrue(row["indicators"])
            self.assertEqual(row["threat_count"], len(row["indicators"]))
            self.assertEqual(row["verdict"], "High Risk / Phishing")
            self.assertIn("spf_status", row)
        finally:
            self.drop_user(user["id"])

    def test_legacy_inconsistent_row_reopens_consistently(self):
        user = self.make_user()
        try:
            # Legacy shape from live: 75% / tech 70 / link 0 / ai 15,
            # no persisted indicators, mismatched verdict label.
            scan_id = database.execute_sql("""
                INSERT INTO scan_history (
                    user_id, sender, subject, final_risk_score, verdict,
                    input_type, technical_score, link_score, ai_score)
                VALUES (?, ?, ?, 75, 'Safe', 'mailbox_sync', 70, 0, 15)
            """, (user["id"],
                  "Johns Hopkins University "
                  "<programs@learn.mygreatlearning.com>",
                  "AI Engineering Programme"), return_lastrowid=True)
            details = database.get_scan_details(scan_id, user_id=user["id"])
            self.assertEqual(details["verdict"], "High Risk / Phishing")
            self.assertTrue(details["indicators"])
            self.assertIn("70/100", details["indicators"][0]["description"])
            self.assertEqual(details["spf_status"], "NOT PROVIDED")
            rows = database.get_unified_scan_history(user["id"])
            self.assertTrue(rows[0]["indicators"])
            self.assertEqual(rows[0]["verdict"], "High Risk / Phishing")
        finally:
            self.drop_user(user["id"])

    def test_mailbox_row_keeps_signals_and_rescan_updates(self):
        user = self.make_user()
        try:
            database.upsert_mailbox_messages(user["id"], 1, [{
                "id": "gmail_course1",
                "sender": "Johns Hopkins University "
                          "<programs@learn.mygreatlearning.com>",
                "subject": "AI Engineering Programme",
                "risk": 75, "provider": "gmail_oauth"}])
            database.update_mailbox_message_risk(
                user["id"], "gmail_course1", 75, "High Risk / Phishing",
                technical_score=70, link_score=0, ai_score=15,
                indicators=[{"rule_id": "RULE-HDR-REPLYTO-14",
                             "type": "Reply-To Mismatch",
                             "description": "legacy basis",
                             "severity": "Critical", "weight": 30}],
                spf_status="NOT PROVIDED")
            log = database.get_mailbox_scan_log(user["id"])
            self.assertEqual(log[0]["technical_score"], 70)
            self.assertTrue(log[0]["indicators"])
            self.assertEqual(log[0]["threat_count"], 1)

            # Rescan with current rules updates the same identity:
            # legit platform mail drops to Safe, still one row.
            parsed = self.legit_parsed()
            parsed.input_type = "mailbox_sync"
            parsed.external_message_id = "gmail_course1"
            result = scan(parsed, user_id=user["id"], save=True)
            self.assertLessEqual(result["final_risk_score"], 30)
            database.update_mailbox_message_risk(
                user["id"], "gmail_course1",
                result["final_risk_score"], result["verdict"],
                technical_score=result["technical_score"],
                link_score=result["link_score"],
                ai_score=result["ai_score"],
                indicators=result["indicators"],
                spf_status=result["spf_status"],
                dkim_status=result["dkim_status"],
                dmarc_status=result["dmarc_status"])
            rows = [r for r in database.get_unified_scan_history(user["id"])
                    if r.get("external_message_id") == "gmail_course1"]
            self.assertEqual(len(rows), 1)
            self.assertLessEqual(rows[0]["final_risk_score"], 30)
            self.assertEqual(rows[0]["verdict"], "Safe")
        finally:
            self.drop_user(user["id"])

    def test_high_risk_always_names_signals_even_if_rule_disabled(self):
        with mocked_network():
            result = run_full_scan(
                paypal_parsed(), save_to_db=False,
                preferences={"disabled_rules": [
                    "RULE-HDR-SPOOF", "RULE-HDR-REPLYTO",
                    "RULE-URL", "RULE-QUISHING", "RULE-BEC",
                    "RULE-CRED", "RULE-AUTH"]})
        self.assertGreaterEqual(result["final_risk_score"], 70)
        self.assertTrue(any(
            i["severity"] in ("Critical", "High", "Medium")
            for i in result["indicators"]))

    def test_frontend_never_claims_no_signals_at_high_risk(self):
        root = Path(__file__).parent
        html = (root / "index.html").read_text()
        self.assertEqual(html, (root / "templates" / "index.html").read_text())
        self.assertIn("Stored explanation incomplete", html)
        self.assertIn("riskScore >= 31", html)
        self.assertNotIn("'NOT CONFIGURED'", html)


class I18nToggleTests(unittest.TestCase):
    """2026-12-08 user report: with English selected, many places
    still showed Roman Urdu (hardcoded sellable-upgrade strings)."""

    URDU_UI_STRINGS = [
        "Ye message scam hai ya nahi", "Muft Scam Check Karain",
        "Is Haftay Ki Safety Summary", "Checks (7 din)",
        "Apne aur ghar walon ko scam se bachayen",
        "Check Karain — Scam Hai Ya Nahi",
        "Message paste karain, jawab yahan aayega",
        "JazzCash OTP wala", "Asal bank alert", "Launch offer — 25% chhoot",
        "Bank Transfer Se Payment Karain", "Payment Request Bhejain",
        "Muft Check Shuru Karain",
        "Sign up zaroori nahi", "Gmail Connect Karain",
        "Khatray pakray gaye", "Hifazat score",
    ]
    ENGLISH_UI_STRINGS = [
        "Is this message a scam?", "Check a Scam for Free",
        "This Week's Safety Summary", "Checks (7 days)",
        "Protect yourself and your family from scams",
        "Check — Is It a Scam?",
        "Paste a message and the answer will appear here",
        "JazzCash OTP example", "Real bank alert",
        "Start a Free Check", "No sign-up needed",
        "Pay by Bank Transfer", "Submit Payment Request",
        "Launch offer — 25% off",
        "Connect Gmail", "Threats flagged", "Safety score",
    ]

    def test_share_text_both_languages(self):
        from scanner.scam_checker import analyze_scam_input as check_scam_text
        result = check_scam_text(
            "JazzCash account band ho jayega, OTP batain bit.ly/x")
        self.assertIn("dangerous", result["share_text_en"])
        self.assertIn("khatarnak", result["share_text_ur"])

    def test_browser_language_toggle_covers_whole_ui(self):
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            for candidate in glob.glob(os.path.expanduser(
                    "~/.local/lib/python*/site-packages")):
                if candidate not in sys.path:
                    sys.path.append(candidate)
            try:
                from playwright.sync_api import sync_playwright
            except ImportError:
                self.skipTest("playwright not available")
        chrome = (os.environ.get("SHIELDMAIL_CHROME")
                  or "/opt/hatch/bin/hatch-chromium-sandbox")
        if not os.path.exists(chrome):
            chrome = (shutil.which("chromium") or shutil.which("google-chrome")
                      or shutil.which("chromium-browser"))
        if not chrome:
            self.skipTest("no chromium executable available")

        canned = {
            "input_kind": "message", "final_risk_score": 95,
            "verdict": "High Risk / Phishing",
            "verdict_en": "High Risk — likely a scam",
            "verdict_ur": "Zyada khatra — ye scam lagta hai",
            "indicators": [{
                "rule_id": "RULE-PK-OTP-30", "type": "OTP / PIN Request",
                "type_ur": "OTP / PIN maanga gaya",
                "severity": "Critical", "weight": 40,
                "description": "Asks for OTP.",
                "description_ur": "OTP maanga gaya hai."}],
            "actions_en": ["Do not share OTP."],
            "actions_ur": ["OTP bilkul na batayen."],
            "share_text_en": "ShieldMail warning: 95% dangerous. Do not share OTP.",
            "share_text_ur": "ShieldMail warning: 95% khatra. OTP na batayen.",
            "links": [], "history_persisted": False,
        }
        root = Path(__file__).parent
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                headless=True, executable_path=chrome, args=["--no-sandbox"])
            try:
                context = browser.new_context(
                    timezone_id="Asia/Karachi",
                    permissions=["clipboard-read", "clipboard-write"])
                page = context.new_page()
                errors = []
                page.on("pageerror", lambda e: errors.append(str(e)))

                def route_handler(route):
                    if "/api/scam-check" in route.request.url:
                        route.fulfill(status=200,
                                      content_type="application/json",
                                      body=json.dumps(canned))
                    else:
                        route.fulfill(status=200,
                                      content_type="application/json",
                                      body="{}")
                page.route("**/api/**", route_handler)
                page.goto((root / "index.html").as_uri())
                page.wait_for_timeout(700)

                # English (default): English everywhere, no Roman Urdu UI.
                body_en = page.locator("body").inner_text()
                for s in self.ENGLISH_UI_STRINGS:
                    self.assertIn(s, body_en)
                for s in self.URDU_UI_STRINGS:
                    self.assertNotIn(s, body_en)
                self.assertIn("Paste the message here",
                              page.get_attribute("#scam-input", "placeholder"))

                # Scam verdict + share warning in English.
                page.evaluate("switchView('scam')")
                page.fill("#scam-input", "JazzCash OTP batain")
                page.click("#run-scam-btn")
                page.wait_for_timeout(500)
                result_en = page.locator("#scam-result-active").inner_text()
                self.assertIn("High Risk", result_en)
                self.assertIn("What you should do", result_en)
                self.assertNotIn("Kya karna chahiye", result_en)
                page.click("#scam-share-btn")
                page.wait_for_timeout(300)
                self.assertIn("dangerous",
                              page.evaluate("navigator.clipboard.readText()"))

                # Roman Urdu: English UI replaced, verdict re-renders.
                page.select_option("#lang-toggle", "ur")
                page.wait_for_timeout(400)
                body_ur = page.locator("body").inner_text()
                for s in self.URDU_UI_STRINGS:
                    self.assertIn(s, body_ur)
                for s in self.ENGLISH_UI_STRINGS:
                    self.assertNotIn(s, body_ur)
                self.assertIn("Message yahan paste karain",
                              page.get_attribute("#scam-input", "placeholder"))
                result_ur = page.locator("#scam-result-active").inner_text()
                self.assertIn("Zyada khatra", result_ur)
                self.assertIn("Kya karna chahiye", result_ur)
                page.click("#scam-share-btn")
                page.wait_for_timeout(300)
                self.assertIn("khatra",
                              page.evaluate("navigator.clipboard.readText()"))
                self.assertEqual(page.evaluate(
                    "localStorage.getItem('shieldmail-lang')"), "ur")

                # Persistence across reload, then back to English.
                page.reload()
                page.wait_for_timeout(700)
                self.assertEqual(page.input_value("#lang-toggle"), "ur")
                self.assertIn("Ye message scam hai ya nahi",
                              page.locator("body").inner_text())
                page.select_option("#lang-toggle", "en")
                page.wait_for_timeout(400)
                body_back = page.locator("body").inner_text()
                self.assertIn("Is this message a scam?", body_back)
                for s in self.URDU_UI_STRINGS:
                    self.assertNotIn(s, body_back)
                self.assertFalse(
                    [e for e in errors if "Unexpected" in e], errors)
            finally:
                browser.close()


class ImapAppPasswordTests(unittest.TestCase):
    """App-password connect path: fake credentials + mocked imaplib only."""

    OK_DNS = {"safe": True, "category": "ok", "reason": "93.184.216.34"}

    def _fake_mail(self, **kw):
        from unittest.mock import MagicMock
        fake = MagicMock()
        fake.select.return_value = ("OK", [b"3"])
        fake.uid.return_value = ("OK", [b""])
        for k, v in kw.items():
            getattr(fake, k).side_effect = v
        return fake

    def test_grouped_app_password_spaces_stripped(self):
        from scanner.live_inbox import connect_and_fetch_inbox, normalize_app_password
        self.assertEqual(normalize_app_password("abcd efgh ijkl mnop"),
                         "abcdefghijklmnop")
        # Real passwords containing spaces are never altered.
        self.assertEqual(normalize_app_password("my real password!"),
                         "my real password!")
        fake = self._fake_mail()
        with patch("scanner.live_inbox.imaplib.IMAP4_SSL", return_value=fake), \
             patch("scanner.unshortener.validate_url_target", return_value=self.OK_DNS):
            res = connect_and_fetch_inbox("user@gmail.com", "abcd efgh ijkl mnop",
                                          user_id=1)
        self.assertTrue(res["success"], res)
        self.assertEqual(res["host"], "imap.gmail.com")
        fake.login.assert_called_once_with("user@gmail.com", "abcdefghijklmnop")

    def test_wrong_password_auth_failed_code(self):
        import imaplib
        from scanner.live_inbox import connect_and_fetch_inbox
        fake = self._fake_mail(login=imaplib.IMAP4.error(
            b"[AUTHENTICATIONFAILED] Invalid credentials (Failure)"))
        with patch("scanner.live_inbox.imaplib.IMAP4_SSL", return_value=fake), \
             patch("scanner.unshortener.validate_url_target", return_value=self.OK_DNS):
            res = connect_and_fetch_inbox("user@gmail.com", "wrongpassword1234",
                                          user_id=1)
        self.assertFalse(res["success"])
        self.assertEqual(res["error_code"], "auth_failed")
        self.assertIn("App-Specific Password", res["error"])

    def test_timeout_is_unreachable_not_auth(self):
        from scanner.live_inbox import connect_and_fetch_inbox
        with patch("scanner.live_inbox.imaplib.IMAP4_SSL",
                   side_effect=socket.timeout("timed out")), \
             patch("scanner.unshortener.validate_url_target", return_value=self.OK_DNS):
            res = connect_and_fetch_inbox("user@gmail.com", "x", user_id=1)
        self.assertFalse(res["success"])
        self.assertEqual(res["error_code"], "unreachable")

    def test_verify_only_does_not_fetch(self):
        from scanner.live_inbox import connect_and_fetch_inbox
        fake = self._fake_mail(uid=socket.timeout("slow mailbox"))
        with patch("scanner.live_inbox.imaplib.IMAP4_SSL", return_value=fake), \
             patch("scanner.unshortener.validate_url_target", return_value=self.OK_DNS):
            res = connect_and_fetch_inbox("user@gmail.com", "abcd efgh ijkl mnop",
                                          user_id=1, verify_only=True)
        self.assertTrue(res["success"], res)
        fake.uid.assert_not_called()

    def test_endpoint_surfaces_auth_error_and_stores_normalized(self):
        database.init_db()
        client = app.test_client()
        email = f"imap-{uuid.uuid4().hex[:8]}@example.test"
        self.assertEqual(client.post("/api/auth/register", json={
            "email": email, "password": "TestPass123!"}).status_code, 200)
        with patch("app.connect_and_fetch_inbox", return_value={
                "success": False, "error_code": "auth_failed",
                "error": "Authentication failed."}):
            res = client.post("/api/mailboxes/connect", json={
                "email": "test@gmail.com", "password": "abcd efgh ijkl mnop",
                "host": "", "port": 993, "provider": "imap"})
        self.assertEqual(res.status_code, 400)
        self.assertIn("App Password", res.get_json()["error"])
        self.assertEqual(res.get_json()["error_code"], "auth_failed")

        captured = {}

        def fake_connect(email_addr, password, host, **kw):
            captured["password"] = password
            captured["verify_only"] = kw.get("verify_only")
            return {"success": True, "host": "imap.gmail.com", "emails": []}

        with patch("app.connect_and_fetch_inbox", side_effect=fake_connect):
            res = client.post("/api/mailboxes/connect", json={
                "email": "test@gmail.com", "password": "abcd efgh ijkl mnop",
                "host": "", "port": 993, "provider": "imap"})
        self.assertEqual(res.status_code, 200, res.get_json())
        self.assertEqual(captured["password"], "abcdefghijklmnop")
        self.assertTrue(captured["verify_only"])

class AdminPaymentTests(unittest.TestCase):
    """Admin panel + manual Meezan bank-transfer approval, 25% prices."""

    @classmethod
    def setUpClass(cls):
        database.init_db()

    def setUp(self):
        self.client = app.test_client()
        self.admin_client = app.test_client()
        self.user = database.create_user(
            email=f"pay-{uuid.uuid4().hex}@example.test",
            auth_provider="test", name="Pay User")
        self.admin = database.get_user_by_email(
            "shehrozsabir410@gmail.com") or database.create_user(
                email="shehrozsabir410@gmail.com",
                auth_provider="test", name="Shehroz Sabir")
        with self.client.session_transaction() as sess:
            sess["user_id"] = self.user["id"]
            sess["user_email"] = self.user["email"]
        with self.admin_client.session_transaction() as sess:
            sess["user_id"] = self.admin["id"]
            sess["user_email"] = self.admin["email"]

    def tearDown(self):
        database.execute_sql(
            "DELETE FROM payment_requests WHERE user_id = ?",
            (self.user["id"],))
        database.execute_sql(
            "DELETE FROM users WHERE id = ?", (self.user["id"],))

    def submit(self, client=None, **over):
        payload = {"plan": "pro", "sender_name": "Pay User",
                   "transaction_id": f"FT{uuid.uuid4().hex[:12]}",
                   "amount": 375, "note": ""}
        payload.update(over)
        return (client or self.client).post(
            "/api/payments/request", json=payload)

    def test_prices_bank_details_and_plan_state(self):
        data = self.client.get("/api/plans").get_json()
        prices = {p["id"]: p for p in data["plans"]}
        self.assertEqual(prices["pro"]["price"], 375)
        self.assertEqual(prices["pro"]["old_price"], 499)
        self.assertEqual(prices["business"]["price"], 1125)
        self.assertEqual(prices["business"]["old_price"], 1499)
        self.assertEqual(data["discount_percent"], 25)
        self.assertEqual(data["bank"]["bank"], "Meezan Bank")
        self.assertEqual(data["bank"]["account_title"], "Shehroz Sabir")
        self.assertEqual(data["bank"]["account_number"], "04170114877619")
        self.assertEqual(data["user"]["plan"], "free")
        self.assertFalse(data["user"]["is_admin"])
        admin = self.admin_client.get("/api/auth/me").get_json()
        self.assertTrue(admin["user"]["is_admin"])
        self.assertEqual(admin["user"]["plan"], "admin")

    def test_submit_creates_pending_and_validation(self):
        guest = app.test_client()
        self.assertEqual(self.submit(client=guest).status_code, 401)
        res = self.submit()
        self.assertEqual(res.status_code, 201, res.get_json())
        req = res.get_json()["request"]
        self.assertEqual(req["status"], "pending")
        self.assertEqual(req["plan"], "pro")
        self.assertEqual(req["amount"], 375)
        mine = self.client.get("/api/payments/my").get_json()
        self.assertEqual(mine["requests"][0]["id"], req["id"])
        # Duplicate pending transaction ID is a conflict.
        self.assertEqual(self.submit(
            transaction_id=req["transaction_id"]).status_code, 409)
        for bad in ({"plan": "free"}, {"sender_name": ""},
                    {"transaction_id": "!!"}, {"amount": 0},
                    {"amount": -5}, {"amount": "abc"},
                    {"sender_name": 123}):
            with self.subTest(bad=bad):
                self.assertEqual(self.submit(**bad).status_code, 400)

    def test_non_admin_forbidden_everywhere(self):
        req = self.submit().get_json()["request"]
        self.assertEqual(
            self.client.get("/api/admin/overview").status_code, 403)
        self.assertEqual(self.client.post(
            f"/api/admin/payments/{req['id']}/approve").status_code, 403)
        self.assertEqual(self.client.post(
            f"/api/admin/payments/{req['id']}/reject").status_code, 403)
        guest = app.test_client()
        self.assertEqual(
            guest.get("/api/admin/overview").status_code, 403)
        # Cross-origin admin POST rejected even for the admin.
        self.assertEqual(self.admin_client.post(
            f"/api/admin/payments/{req['id']}/approve",
            headers={"Origin": "https://evil.example"}).status_code, 403)
        still = database.get_payment_request(req["id"])
        self.assertEqual(still["status"], "pending")

    def test_approve_activates_extends_and_is_idempotent(self):
        from datetime import datetime, timezone, timedelta
        req = self.submit().get_json()["request"]
        res = self.admin_client.post(
            f"/api/admin/payments/{req['id']}/approve")
        self.assertEqual(res.status_code, 200, res.get_json())
        self.assertEqual(res.get_json()["outcome"], "approved")
        user = database.get_user_by_id(self.user["id"])
        self.assertEqual(user["plan"], "pro")
        expiry1 = database.parse_timestamp(user["plan_expires_at"])
        self.assertGreater(
            expiry1, datetime.now(timezone.utc) + timedelta(days=29))
        me = self.client.get("/api/auth/me").get_json()
        self.assertEqual(me["user"]["plan"], "pro")
        self.assertTrue(me["user"]["plan_active"])
        # Double-approve: no double extension.
        again = self.admin_client.post(
            f"/api/admin/payments/{req['id']}/approve")
        self.assertEqual(again.get_json()["outcome"], "already_approved")
        expiry2 = database.parse_timestamp(
            database.get_user_by_id(self.user["id"])["plan_expires_at"])
        self.assertEqual(expiry1, expiry2)
        # Reject after approve conflicts; plan unchanged.
        self.assertEqual(self.admin_client.post(
            f"/api/admin/payments/{req['id']}/reject").status_code, 409)
        # A second approved payment extends from current expiry (+30d).
        req2 = self.submit(plan="business", amount=1125).get_json()["request"]
        self.admin_client.post(f"/api/admin/payments/{req2['id']}/approve")
        user = database.get_user_by_id(self.user["id"])
        self.assertEqual(user["plan"], "business")
        expiry3 = database.parse_timestamp(user["plan_expires_at"])
        self.assertAlmostEqual(
            (expiry3 - expiry1).total_seconds(), 30 * 86400, delta=120)

    def test_reject_keeps_free_plan_and_admin_overview(self):
        req = self.submit().get_json()["request"]
        res = self.admin_client.post(
            f"/api/admin/payments/{req['id']}/reject")
        self.assertEqual(res.get_json()["outcome"], "rejected")
        user = database.get_user_by_id(self.user["id"])
        self.assertEqual(user["plan"] or "free", "free")
        again = self.admin_client.post(
            f"/api/admin/payments/{req['id']}/reject")
        self.assertEqual(again.get_json()["outcome"], "already_rejected")
        overview = self.admin_client.get("/api/admin/overview").get_json()
        self.assertGreaterEqual(overview["stats"]["total_users"], 2)
        self.assertIn("pending_payments", overview["stats"])
        self.assertIn("approved_revenue", overview["stats"])
        self.assertTrue(any(
            p["id"] == req["id"] and p["user_email"] == self.user["email"]
            for p in overview["payments"]))
        self.assertTrue(any(
            u["email"] == self.user["email"] for u in overview["users"]))

    def test_ui_admin_hidden_and_i18n_strings(self):
        html = (Path(__file__).parent / "index.html").read_text()
        self.assertIn('id="nav-admin"', html)
        self.assertIn('class="nav-btn hidden', html)
        for marker in ("Pay by Bank Transfer",
                       "Bank Transfer Se Payment Karain",
                       "Submit Payment Request",
                       "Payment Request Bhejain",
                       "Approve bank-transfer payments",
                       "Bank transfer payments approve karain",
                       "Launch offer — 25% off",
                       "Launch offer — 25% chhoot",
                       "Family Protection — Rs 375/month",
                       "Family Hifazat — Rs 375/month"):
            self.assertIn(marker, html)
        self.assertNotIn("Rs 499/month", html)
        self.assertNotIn("payment is coming soon", html)


class LogoutPersistenceTests(unittest.TestCase):
    """2026-12-09 live bug: sign-out did not persist. Admin nav came
    back on Pricing and a hard reload restored the full Admin session.
    Root causes: concurrent session-modifying requests re-setting the
    cookie after logout's delete, in-flight auth/billing responses
    restoring cached identity, and admin UI rendering from cache."""

    @classmethod
    def setUpClass(cls):
        database.init_db()

    def setUp(self):
        self.client = app.test_client()
        self.admin = database.get_user_by_email(
            "shehrozsabir410@gmail.com") or database.create_user(
                email="shehrozsabir410@gmail.com",
                auth_provider="test", name="Shehroz Sabir")
        with self.client.session_transaction() as sess:
            sess["user_id"] = self.admin["id"]
            sess["user_email"] = self.admin["email"]
            sess["user_name"] = self.admin["name"]

    def test_logout_clears_cookie_and_denies_admin(self):
        me = self.client.get("/api/auth/me")
        self.assertTrue(me.get_json()["user"]["is_admin"])
        self.assertEqual(me.headers.get("Cache-Control"), "no-store")
        self.assertEqual(
            self.client.get("/api/admin/overview").status_code, 200)

        out = self.client.post("/api/auth/logout")
        self.assertEqual(out.status_code, 200)
        cookie = out.headers.get("Set-Cookie", "")
        self.assertIn("shieldmail_session=;", cookie)
        self.assertIn("Max-Age=0", cookie)
        self.assertIn("Path=/", cookie)
        self.assertIn("Secure", cookie)
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)
        self.assertEqual(out.headers.get("Cache-Control"), "no-store")

        # Reload / navigation equivalents: still guest everywhere.
        for _ in range(2):
            me = self.client.get("/api/auth/me").get_json()
            self.assertFalse(me["logged_in"])
            self.assertIsNone(me["user"])
            plans = self.client.get("/api/plans").get_json()
            self.assertFalse(plans["logged_in"])
            self.assertIsNone(plans["user"])
            self.assertEqual(
                self.client.get("/api/admin/overview").status_code, 403)
            self.assertEqual(
                self.client.post(
                    "/api/admin/payments/1/approve").status_code, 403)

    def test_read_endpoints_never_reset_session_cookie(self):
        # A session whose numeric id belongs to another instance used
        # to be rewritten on read, emitting a full Set-Cookie that
        # could land after logout and resurrect the session.
        client = app.test_client()
        with client.session_transaction() as sess:
            sess["user_id"] = 999999
            sess["user_email"] = self.admin["email"]
            sess["user_name"] = self.admin["name"]
        for path in ("/api/auth/me", "/api/plans", "/api/admin/overview"):
            res = client.get(path)
            self.assertNotIn("shieldmail_session=",
                             res.headers.get("Set-Cookie", ""), path)
            self.assertEqual(res.headers.get("Cache-Control"),
                             "no-store", path)

    def test_signin_persists_and_relogin_after_logout(self):
        client = app.test_client()
        email = f"logout-{uuid.uuid4().hex}@example.test"
        # Direct creation: the register endpoint is IP-rate-limited
        # across the whole suite.
        database.create_user(email=email, password="password123",
                             name="Logout User")
        res = client.post("/api/auth/login", json={
            "email": email, "password": "password123"})
        self.assertEqual(res.status_code, 200, res.get_json())
        # Session persists across requests/reload while signed in.
        self.assertTrue(client.get("/api/auth/me").get_json()["logged_in"])
        self.assertTrue(client.get("/api/auth/me").get_json()["logged_in"])
        client.post("/api/auth/logout")
        self.assertFalse(client.get("/api/auth/me").get_json()["logged_in"])
        res = client.post("/api/auth/login", json={
            "email": email, "password": "password123"})
        self.assertEqual(res.status_code, 200, res.get_json())
        self.assertTrue(client.get("/api/auth/me").get_json()["logged_in"])
        database.execute_sql(
            "DELETE FROM users WHERE email = ?", (email,))

    def test_browser_signout_survives_navigation_reload_resurrection(self):
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            for candidate in glob.glob(os.path.expanduser(
                    "~/.local/lib/python*/site-packages")):
                if candidate not in sys.path:
                    sys.path.append(candidate)
            try:
                from playwright.sync_api import sync_playwright
            except ImportError:
                self.skipTest("playwright not available")
        chrome = (os.environ.get("SHIELDMAIL_CHROME")
                  or "/opt/hatch/bin/hatch-chromium-sandbox")
        if not os.path.exists(chrome):
            chrome = (shutil.which("chromium") or shutil.which("google-chrome")
                      or shutil.which("chromium-browser"))
        if not chrome:
            self.skipTest("no chromium executable available")

        admin_user = {"id": 1, "name": "Admin",
                      "email": "shehrozsabir410@gmail.com",
                      "is_admin": True, "plan": "admin",
                      "plan_active": True, "role": "admin"}
        server = {"logged_in": True, "logout_calls": 0}

        def route_handler(route):
            url = route.request.url
            if "/api/auth/logout" in url:
                server["logged_in"] = False
                server["logout_calls"] += 1
                body = {"success": True}
            elif "/api/auth/me" in url:
                body = ({"logged_in": True, "user": admin_user,
                         "mailboxes_count": 1}
                        if server["logged_in"]
                        else {"logged_in": False, "user": None})
            elif "/api/plans" in url:
                body = {"success": True, "plans": [],
                        "logged_in": server["logged_in"],
                        "user": admin_user if server["logged_in"] else None,
                        "my_requests": []}
            elif "/api/admin/overview" in url:
                if server["logged_in"]:
                    route.fulfill(status=200,
                                  content_type="application/json",
                                  body=json.dumps({
                                      "success": True, "stats": {
                                          "total_users": 1,
                                          "pending_payments": 0,
                                          "active_paid_plans": 0,
                                          "approved_revenue": 0},
                                      "payments": [], "users": []}))
                    return
                route.fulfill(status=403,
                              content_type="application/json",
                              body=json.dumps(
                                  {"success": False,
                                   "error": "Admin access only."}))
                return
            else:
                body = {}
            route.fulfill(status=200, content_type="application/json",
                          body=json.dumps(body))

        root = Path(__file__).parent
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                headless=True, executable_path=chrome, args=["--no-sandbox"])
            try:
                page = browser.new_context(
                    timezone_id="Asia/Karachi").new_page()
                errors = []
                page.on("pageerror", lambda e: errors.append(str(e)))
                page.route("**/api/**", route_handler)
                page.goto((root / "index.html").as_uri())
                page.wait_for_timeout(900)
                # Server-confirmed admin: nav visible.
                self.assertNotIn(
                    "hidden", page.get_attribute("#nav-admin", "class"))

                page.evaluate("handleLogout()")
                page.wait_for_timeout(900)
                self.assertIn(
                    "hidden", page.get_attribute("#nav-admin", "class"))
                self.assertEqual(page.evaluate(
                    "localStorage.getItem('shieldmail_user')"), None)
                self.assertTrue(page.evaluate(
                    "Boolean(localStorage.getItem("
                    "'shieldmail_signed_out'))"))

                # Pricing navigation must not bring Admin back.
                page.evaluate("switchView('pricing')")
                page.wait_for_timeout(600)
                self.assertIn(
                    "hidden", page.get_attribute("#nav-admin", "class"))
                self.assertIn("Sign in to see your current plan",
                              page.locator("#my-plan-status").inner_text())

                # Language switch + reload: still guest.
                page.select_option("#lang-toggle", "ur")
                page.wait_for_timeout(400)
                self.assertIn(
                    "hidden", page.get_attribute("#nav-admin", "class"))
                page.reload()
                page.wait_for_timeout(900)
                self.assertIn(
                    "hidden", page.get_attribute("#nav-admin", "class"))
                self.assertNotIn(
                    "Admin", page.locator("#auth-label").inner_text())

                # Even if a late Set-Cookie resurrects the server
                # session, the tombstone keeps this browser guest and
                # re-clears the server session.
                server["logged_in"] = True
                calls_before = server["logout_calls"]
                page.reload()
                page.wait_for_timeout(900)
                self.assertIn(
                    "hidden", page.get_attribute("#nav-admin", "class"))
                self.assertGreater(server["logout_calls"], calls_before)
                self.assertFalse(server["logged_in"])
                self.assertFalse(
                    [e for e in errors if "Unexpected" in e], errors)
            finally:
                browser.close()


if __name__ == "__main__":
    unittest.main()
