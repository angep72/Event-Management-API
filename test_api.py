import json
import threading
import unittest
from http.client import HTTPConnection

from app import EventAPIServer


class EventAPITest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = EventAPIServer(("127.0.0.1", 0))
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.port = cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def setUp(self):
        self.server.users.clear()
        self.server.tokens.clear()
        self.server.events.clear()

    def request(self, method, path, payload=None, token=None):
        connection = HTTPConnection("127.0.0.1", self.port)
        headers = {}
        body = None
        if payload is not None:
            body = json.dumps(payload)
            headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = "Bearer " + token
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        result = json.loads(response.read()) if response.status != 204 else None
        connection.close()
        return response.status, result

    def register(self, username="alice"):
        status, response = self.request(
            "POST", "/auth/register", {"username": username, "password": "secure-pass"}
        )
        self.assertEqual(status, 201)
        return response["token"]

    def test_registration_login_and_password_validation(self):
        status, _ = self.request(
            "POST", "/auth/register", {"username": "alice", "password": "short"}
        )
        self.assertEqual(status, 400)
        token = self.register()
        status, login = self.request(
            "POST", "/auth/login", {"username": "alice", "password": "secure-pass"}
        )
        self.assertEqual(status, 201)
        self.assertNotEqual(token, login["token"])
        status, _ = self.request(
            "POST", "/auth/login", {"username": "alice", "password": "incorrect"}
        )
        self.assertEqual(status, 401)

    def test_event_crud_requires_authentication_and_is_user_scoped(self):
        status, _ = self.request("GET", "/events")
        self.assertEqual(status, 401)

        alice_token = self.register("alice")
        status, created = self.request(
            "POST",
            "/events",
            {"title": "Community meetup", "description": "Monthly event"},
            alice_token,
        )
        self.assertEqual(status, 201)
        event = created["event"]
        event_id = event["id"]
        self.assertNotIn("owner", event)

        status, listing = self.request("GET", "/events", token=alice_token)
        self.assertEqual(status, 200)
        self.assertEqual([item["id"] for item in listing["events"]], [event_id])

        bob_token = self.register("bob")
        status, _ = self.request("GET", f"/events/{event_id}", token=bob_token)
        self.assertEqual(status, 404)

        status, updated = self.request(
            "PUT", f"/events/{event_id}", {"title": "Updated meetup"}, alice_token
        )
        self.assertEqual(status, 200)
        self.assertEqual(updated["event"]["title"], "Updated meetup")

        status, _ = self.request("DELETE", f"/events/{event_id}", token=alice_token)
        self.assertEqual(status, 204)
        status, _ = self.request("GET", f"/events/{event_id}", token=alice_token)
        self.assertEqual(status, 404)


if __name__ == "__main__":
    unittest.main()
