import hashlib
import hmac
import json
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit
from uuid import uuid4


MAX_BODY_SIZE = 1_048_576
PASSWORD_ITERATIONS = 310_000


class EventAPIHandler(BaseHTTPRequestHandler):
    def _send_json(self, status, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None
        if length <= 0 or length > MAX_BODY_SIZE:
            return None
        try:
            body = json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return None
        return body if isinstance(body, dict) else None

    def _current_user(self):
        authorization = self.headers.get("Authorization", "")
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token:
            return None
        return self.server.tokens.get(token)

    def _route(self):
        parts = [unquote(part) for part in urlsplit(self.path).path.strip("/").split("/")]
        return parts

    def do_POST(self):
        parts = self._route()
        data = self._read_json()
        if data is None:
            return self._send_json(400, {"error": "A valid JSON object is required"})

        if parts == ["auth", "register"]:
            username = data.get("username")
            password = data.get("password")
            if not isinstance(username, str) or not username.strip():
                return self._send_json(400, {"error": "Username is required"})
            if not isinstance(password, str) or len(password) < 8:
                return self._send_json(400, {"error": "Password must be at least 8 characters"})
            username = username.strip()
            if username in self.server.users:
                return self._send_json(409, {"error": "Username is already registered"})
            salt = secrets.token_bytes(16)
            password_hash = hashlib.pbkdf2_hmac(
                "sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS
            )
            self.server.users[username] = (salt, password_hash)
            return self._issue_token(username)

        if parts == ["auth", "login"]:
            username = data.get("username")
            password = data.get("password")
            account = self.server.users.get(username) if isinstance(username, str) else None
            if account is None or not isinstance(password, str):
                return self._send_json(401, {"error": "Invalid username or password"})
            salt, expected_hash = account
            password_hash = hashlib.pbkdf2_hmac(
                "sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS
            )
            if not hmac.compare_digest(password_hash, expected_hash):
                return self._send_json(401, {"error": "Invalid username or password"})
            return self._issue_token(username)

        user = self._current_user()
        if user is None:
            return self._send_json(401, {"error": "Authentication required"})
        if parts == ["events"]:
            title = data.get("title")
            if not isinstance(title, str) or not title.strip():
                return self._send_json(400, {"error": "Event title is required"})
            event = {
                "id": str(uuid4()),
                "title": title.strip(),
                "description": data.get("description", ""),
                "starts_at": data.get("starts_at"),
                "owner": user,
            }
            if not isinstance(event["description"], str) or (
                event["starts_at"] is not None and not isinstance(event["starts_at"], str)
            ):
                return self._send_json(400, {"error": "Invalid event fields"})
            self.server.events[event["id"]] = event
            return self._send_json(201, {"event": self._public_event(event)})
        return self._send_json(404, {"error": "Not found"})

    def do_GET(self):
        parts = self._route()
        user = self._current_user()
        if user is None:
            return self._send_json(401, {"error": "Authentication required"})
        if parts == ["events"]:
            events = [
                self._public_event(event)
                for event in self.server.events.values()
                if event["owner"] == user
            ]
            return self._send_json(200, {"events": events})
        if len(parts) == 2 and parts[0] == "events":
            event = self.server.events.get(parts[1])
            if event is None or event["owner"] != user:
                return self._send_json(404, {"error": "Event not found"})
            return self._send_json(200, {"event": self._public_event(event)})
        return self._send_json(404, {"error": "Not found"})

    def do_PUT(self):
        parts = self._route()
        user = self._current_user()
        if user is None:
            return self._send_json(401, {"error": "Authentication required"})
        if len(parts) != 2 or parts[0] != "events":
            return self._send_json(404, {"error": "Not found"})
        event = self.server.events.get(parts[1])
        if event is None or event["owner"] != user:
            return self._send_json(404, {"error": "Event not found"})
        data = self._read_json()
        if data is None or not data:
            return self._send_json(400, {"error": "A non-empty JSON object is required"})
        if set(data) - {"title", "description", "starts_at"}:
            return self._send_json(400, {"error": "Unsupported event field"})
        updated = dict(event)
        updated.update(data)
        if not isinstance(updated["title"], str) or not updated["title"].strip():
            return self._send_json(400, {"error": "Event title is required"})
        if not isinstance(updated["description"], str) or (
            updated["starts_at"] is not None and not isinstance(updated["starts_at"], str)
        ):
            return self._send_json(400, {"error": "Invalid event fields"})
        updated["title"] = updated["title"].strip()
        self.server.events[parts[1]] = updated
        return self._send_json(200, {"event": self._public_event(updated)})

    def do_DELETE(self):
        parts = self._route()
        user = self._current_user()
        if user is None:
            return self._send_json(401, {"error": "Authentication required"})
        if len(parts) != 2 or parts[0] != "events":
            return self._send_json(404, {"error": "Not found"})
        event = self.server.events.get(parts[1])
        if event is None or event["owner"] != user:
            return self._send_json(404, {"error": "Event not found"})
        del self.server.events[parts[1]]
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _issue_token(self, username):
        token = secrets.token_urlsafe(32)
        self.server.tokens[token] = username
        self._send_json(201, {"token": token, "token_type": "Bearer"})

    @staticmethod
    def _public_event(event):
        return {key: value for key, value in event.items() if key != "owner"}


class EventAPIServer(ThreadingHTTPServer):
    def __init__(self, address, handler=EventAPIHandler):
        super().__init__(address, handler)
        self.users = {}
        self.tokens = {}
        self.events = {}


if __name__ == "__main__":
    server = EventAPIServer(("127.0.0.1", 8000))
    print("Event API listening on http://127.0.0.1:8000")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
