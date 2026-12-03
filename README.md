# Event Management API

A dependency-free event management HTTP API with bearer-token authentication.
It uses Python 3's standard library.

## Run

```sh
python3 app.py
```

The server listens on `http://127.0.0.1:8000`. Run the tests with:

```sh
python3 -m unittest
```

## API

All request and response bodies use JSON.

| Method | Path | Description | Authentication |
| --- | --- | --- | --- |
| `POST` | `/auth/register` | Register with `username` and a password of at least 8 characters; returns a bearer token | No |
| `POST` | `/auth/login` | Log in with `username` and `password`; returns a bearer token | No |
| `GET` | `/events` | List the authenticated user's events | Yes |
| `POST` | `/events` | Create an event with `title` and optional `description` and `starts_at` | Yes |
| `GET` | `/events/{id}` | Get one of the authenticated user's events | Yes |
| `PUT` | `/events/{id}` | Update an event's `title`, `description`, or `starts_at` | Yes |
| `DELETE` | `/events/{id}` | Delete one of the authenticated user's events | Yes |

Send authenticated requests with the `Authorization` header using the bearer
token returned by registration or login. Accounts, tokens, and events are held
in memory and are cleared when the server stops; this implementation is
intended as a simple API example, not production storage.