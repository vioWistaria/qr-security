import io
import os
import unittest

import ZTapp

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")


class QrSecurityApiTest(unittest.TestCase):
    def setUp(self):
        self.client = ZTapp.app.test_client()

    def test_healthz(self):
        resp = self.client.get("/healthz")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json()["status"], "ok")

    def test_metrics_endpoint(self):
        resp = self.client.get("/metrics")
        if ZTapp.METRICS_AVAILABLE:
            self.assertEqual(resp.status_code, 200)
            self.assertIn(b"qr_scan_requests_total", resp.data)
        else:
            self.assertEqual(resp.status_code, 503)

    def test_scan_benign_fixture(self):
        with open(os.path.join(FIXTURES, "01_S.png"), "rb") as f:
            payload = {"file": (io.BytesIO(f.read()), "01_S.png")}
        resp = self.client.post(
            "/scan", data=payload, content_type="multipart/form-data"
        )
        self.assertEqual(resp.status_code, 200)
        body = resp.get_json()
        self.assertIn("score", body)
        self.assertIn("decision", body)

    def test_scan_malicious_fixture(self):
        with open(os.path.join(FIXTURES, "10_M.png"), "rb") as f:
            payload = {"file": (io.BytesIO(f.read()), "10_M.png")}
        resp = self.client.post(
            "/scan", data=payload, content_type="multipart/form-data"
        )
        self.assertEqual(resp.status_code, 200)
        body = resp.get_json()
        self.assertIn("score", body)

    def test_config_update(self):
        resp = self.client.post(
            "/config", json={"low_threshold": 55, "high_threshold": 85}
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json()["config"]["low_threshold"], 55)


if __name__ == "__main__":
    unittest.main()
