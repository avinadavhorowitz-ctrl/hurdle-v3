import asyncio
import hashlib
import hmac
import http
import json
import mimetypes
import os
import secrets
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from dotenv import load_dotenv
from websockets.asyncio.server import serve
from websockets.datastructures import Headers
from websockets.exceptions import ConnectionClosed
from werkzeug.security import check_password_hash, generate_password_hash

from db import get_db_connection, init_db

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"

PORT = int(os.environ.get("PORT", "8080"))
SECRET_KEY = os.environ.get("SECRET_KEY", "dev-secret-change-me").encode("utf-8")

# --- In-memory WebSocket state ---
# username -> websocket
online_clients = {}
# websocket -> {"username": str, "match_id": str | None}
client_meta = {}
# challenge_id -> {"from": str, "to": str}
pending_challenges = {}
# match_id -> dict
active_matches = {}


# --- Signed Session Cookie Helpers ---
def sign_session(username: str, is_admin: bool) -> str:
    payload = f"{username}|{1 if is_admin else 0}"
    sig = hmac.new(SECRET_KEY, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}|{sig}"


def verify_session(cookie_header: str):
    if not cookie_header:
        return None
    cookies = {}
    for part in cookie_header.split(";"):
        if "=" in part:
            k, v = part.strip().split("=", 1)
            cookies[k] = v
    token = cookies.get("hurdle_session")
    if not token:
        return None
    parts = token.split("|")
    if len(parts) != 3:
        return None
    username, admin_flag, sig = parts
    payload = f"{username}|{admin_flag}"
    expected = hmac.new(SECRET_KEY, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    return {"username": username, "is_admin": admin_flag == "1"}


# --- Wordlist & Scoring Helpers ---
def load_wordlists():
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT word, list_type FROM words ORDER BY word ASC;")
    rows = cur.fetchall()
    cur.close()
    conn.close()
    options = [r["word"].lower() for r in rows if r["list_type"] == "options"]
    guesses = [r["word"].lower() for r in rows if r["list_type"] == "guesses"]
    return options, guesses


def is_approved_user(username: str) -> bool:
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT is_approved FROM users WHERE username = %s;", (username,))
    row = cur.fetchone()
    cur.close()
    conn.close()
    return bool(row and row["is_approved"])


def evaluate_guess(guess: str, secret: str):
    colors = []
    for i in range(5):
        ch = guess[i]
        if ch == secret[i]:
            colors.append("green")
        elif ch in secret:
            occ = sum(1 for w in range(i + 1) if guess[w] == ch)
            if occ > secret.count(ch):
                colors.append("purple")
            else:
                colors.append("orange")
        else:
            colors.append("red")
    return colors


# --- HTTP Response Helpers ---
def make_response(connection, status, body, content_type="text/html; charset=utf-8", set_cookie=None):
    headers = Headers([("Content-Type", content_type)])
    if set_cookie:
        headers["Set-Cookie"] = set_cookie
    if isinstance(body, str):
        body = body.encode("utf-8")
    return connection.respond(status, body.decode("utf-8") if content_type.startswith("text/") or "json" in content_type else body) if not set_cookie else _raw_response(status, headers, body)


def _raw_response(status, headers, body_bytes):
    from websockets.http11 import Response
    headers["Content-Length"] = str(len(body_bytes))
    return Response(status.value, status.phrase, headers, body_bytes)


def http_json(status, data, set_cookie=None):
    headers = Headers([("Content-Type", "application/json; charset=utf-8")])
    if set_cookie:
        headers["Set-Cookie"] = set_cookie
    body = json.dumps(data, default=str).encode("utf-8")
    return _raw_response(status, headers, body)


def http_html(status, html_text, set_cookie=None):
    headers = Headers([("Content-Type", "text/html; charset=utf-8")])
    if set_cookie:
        headers["Set-Cookie"] = set_cookie
    body = html_text.encode("utf-8")
    return _raw_response(status, headers, body)


def http_redirect(location, set_cookie=None):
    headers = Headers([("Location", location), ("Content-Type", "text/plain; charset=utf-8")])
    if set_cookie:
        headers["Set-Cookie"] = set_cookie
    return _raw_response(http.HTTPStatus.FOUND, headers, b"")


def serve_template(name, replacements=None):
    html = (TEMPLATES_DIR / name).read_text(encoding="utf-8")
    if replacements:
        for k, v in replacements.items():
            html = html.replace(f"{{{{ {k} }}}}", str(v))
    return http_html(http.HTTPStatus.OK, html)


# --- HTTP Request Handler (runs on the same port as WebSockets) ---
def handle_http(connection, request):
    # Let WebSocket upgrade requests pass through to handle_ws
    if request.headers.get("Upgrade", "").lower() == "websocket":
        return None

    parsed = urlparse(request.path)
    path = parsed.path

    if path == "/healthz":
        return http_html(http.HTTPStatus.OK, "OK")

    # Serve static files
    if path.startswith("/static/"):
        file_path = (STATIC_DIR / path[len("/static/"):]).resolve()
        if str(file_path).startswith(str(STATIC_DIR.resolve())) and file_path.is_file():
            ctype, _ = mimetypes.guess_type(str(file_path))
            headers = Headers([("Content-Type", ctype or "application/octet-stream")])
            return _raw_response(http.HTTPStatus.OK, headers, file_path.read_bytes())
        return http_json(http.HTTPStatus.NOT_FOUND, {"error": "Static file not found"})

    # Read body for POST/DELETE if present (websockets 14 exposes headers; simple query-based or headerless JSON)
    user = verify_session(request.headers.get("Cookie", ""))

    # Page routes
    if path == "/login":
        if user:
            return http_redirect("/")
        return serve_template("login.html")

    if path == "/":
        if not user:
            return http_redirect("/login")
        admin_link = '<a href="/admin">Admin Panel</a>' if user["is_admin"] else ""
        return serve_template("wordle.html", {"username": user["username"], "admin_link": admin_link})

    if path == "/online":
        if not user:
            return http_redirect("/login")
        admin_link = '<a href="/admin">Admin Panel</a>' if user["is_admin"] else ""
        return serve_template("online.html", {"username": user["username"], "admin_link": admin_link})

    if path == "/admin":
        if not user or not user["is_admin"]:
            return http_redirect("/login")
        return serve_template("admin.html", {"username": user["username"]})

    if path == "/logout":
        return http_redirect("/login", set_cookie="hurdle_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax")

    # GET API routes
    if path == "/api/words":
        if not user:
            return http_json(http.HTTPStatus.UNAUTHORIZED, {"error": "Authentication required"})
        options, guesses = load_wordlists()
        return http_json(http.HTTPStatus.OK, {"options": options, "guesses": guesses})

    # For auth & admin actions we use WebSocket JSON messages in the browser
    return http_json(http.HTTPStatus.NOT_FOUND, {"error": "Not found"})


# --- WebSocket JSON Handler ---
async def send_json(ws, payload):
    await ws.send(json.dumps(payload))


async def broadcast_online_users():
    users = sorted(online_clients.keys())
    for uname, ws in list(online_clients.items()):
        peers = [u for u in users if u != uname]
        try:
            await send_json(ws, {"type": "online_users", "users": peers})
        except Exception:
            pass


async def handle_ws(websocket):
    session_user = verify_session(websocket.request.headers.get("Cookie", ""))
    username = session_user["username"] if session_user else None
    is_admin = session_user["is_admin"] if session_user else False

    if username and is_approved_user(username):
        online_clients[username] = websocket
        client_meta[websocket] = {"username": username, "match_id": None}
        await send_json(websocket, {"type": "init", "username": username, "is_admin": is_admin})
        await broadcast_online_users()

    try:
        async for raw in websocket:
            try:
                data = json.loads(raw)
            except json.JSONDecodeError:
                await send_json(websocket, {"type": "error", "message": "Invalid JSON."})
                continue

            msg_type = data.get("type")

            # --- Auth over WebSocket (JSON) ---
            if msg_type == "register":
                u = (data.get("username") or "").strip()
                p = data.get("password") or ""
                if not u or len(p) < 4:
                    await send_json(websocket, {"type": "auth_error", "message": "Username required & password >= 4 chars."})
                    continue
                conn = get_db_connection()
                cur = conn.cursor()
                try:
                    cur.execute(
                        "INSERT INTO users (username, password_hash, is_admin, is_approved) VALUES (%s, %s, FALSE, FALSE);",
                        (u, generate_password_hash(p)),
                    )
                    conn.commit()
                    await send_json(websocket, {"type": "register_ok", "message": "Account created! Wait for admin approval."})
                except Exception:
                    conn.rollback()
                    await send_json(websocket, {"type": "auth_error", "message": "Username already exists."})
                finally:
                    cur.close()
                    conn.close()
                continue

            if msg_type == "login":
                u = (data.get("username") or "").strip()
                p = data.get("password") or ""
                conn = get_db_connection()
                cur = conn.cursor()
                cur.execute("SELECT * FROM users WHERE username = %s;", (u,))
                row = cur.fetchone()
                cur.close()
                conn.close()
                if not row or not check_password_hash(row["password_hash"], p):
                    await send_json(websocket, {"type": "auth_error", "message": "Invalid username or password."})
                    continue
                if not row["is_approved"]:
                    await send_json(websocket, {"type": "auth_error", "message": "Account pending admin approval."})
                    continue
                # Send signed cookie token back so the browser can set document.cookie or hit /set-session
                token = sign_session(row["username"], bool(row["is_admin"]))
                await send_json(websocket, {
                    "type": "login_ok",
                    "username": row["username"],
                    "is_admin": bool(row["is_admin"]),
                    "session_token": token,
                })
                continue

            if not username:
                await send_json(websocket, {"type": "error", "message": "Please log in first."})
                continue

            # --- Admin over WebSocket (JSON) ---
            if msg_type == "admin_list_users":
                if not is_admin:
                    await send_json(websocket, {"type": "error", "message": "Admin required."})
                    continue
                conn = get_db_connection()
                cur = conn.cursor()
                cur.execute("SELECT id, username, is_admin, is_approved, created_at FROM users ORDER BY created_at DESC;")
                users = cur.fetchall()
                cur.close()
                conn.close()
                await send_json(websocket, {"type": "admin_users", "users": json.loads(json.dumps(users, default=str))})

            elif msg_type == "admin_set_approval":
                if not is_admin:
                    continue
                uid = int(data.get("user_id"))
                approve = bool(data.get("is_approved"))
                conn = get_db_connection()
                cur = conn.cursor()
                cur.execute("UPDATE users SET is_approved = %s WHERE id = %s AND is_admin = FALSE;", (approve, uid))
                conn.commit()
                cur.close()
                conn.close()
                await send_json(websocket, {"type": "admin_action_ok", "message": "User updated."})

            elif msg_type == "admin_delete_user":
                if not is_admin:
                    continue
                uid = int(data.get("user_id"))
                conn = get_db_connection()
                cur = conn.cursor()
                cur.execute("DELETE FROM users WHERE id = %s AND is_admin = FALSE;", (uid,))
                conn.commit()
                cur.close()
                conn.close()
                await send_json(websocket, {"type": "admin_action_ok", "message": "User deleted."})

            elif msg_type == "admin_add_word":
                if not is_admin:
                    continue
                word = (data.get("word") or "").strip().lower()
                list_type = data.get("list_type")
                if len(word) != 5 or not word.isalpha() or list_type not in ("options", "guesses"):
                    await send_json(websocket, {"type": "admin_word_result", "message": "Invalid 5-letter word or list."})
                    continue
                conn = get_db_connection()
                cur = conn.cursor()
                cur.execute("INSERT INTO words (word, list_type) VALUES (%s, %s) ON CONFLICT DO NOTHING;", (word, list_type))
                conn.commit()
                cur.close()
                conn.close()
                await send_json(websocket, {"type": "admin_word_result", "message": f"Added '{word}' to {list_type}."})

            elif msg_type == "admin_delete_word":
                if not is_admin:
                    continue
                word = (data.get("word") or "").strip().lower()
                list_type = data.get("list_type")
                if list_type not in ("options", "guesses"):
                    continue
                conn = get_db_connection()
                cur = conn.cursor()
                cur.execute("DELETE FROM words WHERE word = %s AND list_type = %s;", (word, list_type))
                conn.commit()
                cur.close()
                conn.close()
                await send_json(websocket, {"type": "admin_word_result", "message": f"Removed '{word}' from {list_type}."})

            # --- Online 1v1 Matchmaking & Gameplay ---
            elif msg_type == "challenge_send":
                target = (data.get("target") or "").strip()
                if target not in online_clients or target == username:
                    await send_json(websocket, {"type": "error", "message": "Target player is not online."})
                    continue
                if client_meta[websocket]["match_id"] or client_meta[online_clients[target]]["match_id"]:
                    await send_json(websocket, {"type": "error", "message": "One of you is already in a match."})
                    continue
                cid = secrets.token_hex(4)
                pending_challenges[cid] = {"from": username, "to": target}
                await send_json(online_clients[target], {"type": "challenge_received", "challenge_id": cid, "from": username})

            elif msg_type == "challenge_respond":
                cid = data.get("challenge_id")
                accept = bool(data.get("accept"))
                ch = pending_challenges.pop(cid, None)
                if not ch or ch["to"] != username:
                    continue
                challenger = ch["from"]
                challenger_ws = online_clients.get(challenger)
                if not accept:
                    if challenger_ws:
                        await send_json(challenger_ws, {"type": "challenge_declined", "by": username})
                    continue
                if not challenger_ws:
                    continue
                match_id = secrets.token_hex(6)
                active_matches[match_id] = {
                    "setter": challenger,
                    "guesser": username,
                    "secret": None,
                    "attempts": [],
                    "hints_used": 0,
                    "status": "picking_secret",
                }
                client_meta[challenger_ws]["match_id"] = match_id
                client_meta[websocket]["match_id"] = match_id
                await send_json(challenger_ws, {"type": "match_role", "match_id": match_id, "role": "setter", "opponent": username})
                await send_json(websocket, {"type": "match_role", "match_id": match_id, "role": "guesser", "opponent": challenger})

            elif msg_type == "set_secret":
                match_id = client_meta[websocket]["match_id"]
                match = active_matches.get(match_id)
                if not match or match["setter"] != username or match["status"] != "picking_secret":
                    continue
                secret = (data.get("word") or "").strip().lower()
                options, _ = load_wordlists()
                if len(secret) != 5 or secret not in options:
                    await send_json(websocket, {"type": "error", "message": "Secret word must be a valid 5-letter word in options."})
                    continue
                match["secret"] = secret
                match["status"] = "playing"
                if match["setter"] in online_clients:
                    await send_json(online_clients[match["setter"]], {"type": "tracking_start", "guesser": match["guesser"]})
                if match["guesser"] in online_clients:
                    await send_json(online_clients[match["guesser"]], {"type": "board_start", "setter": match["setter"]})

            elif msg_type == "submit_guess":
                match_id = client_meta[websocket]["match_id"]
                match = active_matches.get(match_id)
                if not match or match["guesser"] != username or match["status"] != "playing":
                    continue
                guess = (data.get("word") or "").strip().lower()
                _, guesses = load_wordlists()
                if len(guess) != 5 or guess not in guesses:
                    await send_json(websocket, {"type": "error", "message": "Please input a valid 5-letter word."})
                    continue
                row_index = len(match["attempts"])
                colors = evaluate_guess(guess, match["secret"])
                match["attempts"].append({"word": guess, "colors": colors})
                won = guess == match["secret"]
                lost = (not won) and (row_index >= 5)
                payload_base = {
                    "row": row_index,
                    "word": guess,
                    "colors": colors,
                    "won": won,
                    "lost": lost,
                    "secret": match["secret"] if (won or lost) else None,
                }
                if match["guesser"] in online_clients:
                    await send_json(online_clients[match["guesser"]], {"type": "guess_result", **payload_base})
                if match["setter"] in online_clients:
                    await send_json(online_clients[match["setter"]], {"type": "opponent_progress", **payload_base})
                if won or lost:
                    match["status"] = "finished"
                    for p in (match["setter"], match["guesser"]):
                        pws = online_clients.get(p)
                        if pws and pws in client_meta:
                            client_meta[pws]["match_id"] = None

            elif msg_type == "request_hint":
                match_id = client_meta[websocket]["match_id"]
                match = active_matches.get(match_id)
                if not match or match["guesser"] != username or match["status"] != "playing":
                    continue
                secret = match["secret"]
                letter = secret[match["hints_used"] % len(secret)]
                match["hints_used"] += 1
                await send_json(websocket, {"type": "hint", "letter": letter})

    except ConnectionClosed:
        pass
    finally:
        if username and online_clients.get(username) is websocket:
            del online_clients[username]
        meta = client_meta.pop(websocket, None)
        if meta and meta.get("match_id"):
            match = active_matches.pop(meta["match_id"], None)
            if match:
                other = match["guesser"] if match["setter"] == username else match["setter"]
                other_ws = online_clients.get(other)
                if other_ws:
                    client_meta.get(other_ws, {})["match_id"] = None
                    try:
                        await send_json(other_ws, {"type": "opponent_disconnected", "secret": match.get("secret")})
                    except Exception:
                        pass
        if username:
            await broadcast_online_users()


async def main():
    try:
        init_db()
    except Exception as e:
        print(f"Warning: DB init failed on startup: {e}")

    async with serve(handle_ws, "0.0.0.0", PORT, process_request=handle_http):
        print(f"Single-service Hurdle server (HTTP + WebSocket) running on port {PORT}...")
        await asyncio.Future()


if __name__ == "__main__":
    asyncio.run(main())
