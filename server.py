import base64
import hashlib
import hmac
import http.cookies
import sys
import time
import getpass
import json
import os
import re
import secrets
from datetime import date
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen
import webbrowser
from permits import PermitError, apply_permit
from transfer_workflow import (apply_asset_transfer, asset_transfer, check_direct_transfers,
                               queue_transfer, visible_requests)
from responsibilities import WarehouseScopeError, check_warehouse_delta, check_main_warehouse_registration

ROOT = Path(__file__).resolve().parent
PORT = 8765
ORIGIN = f"http://127.0.0.1:{PORT}"
SESSION = secrets.token_urlsafe(32)
LIMIT = 900_000
LOCK = Lock()
USERS = ROOT / "users.json"
SESSIONS = {}
FAILS = {"n": 0, "until": 0.0}

def hash_password(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000).hex()

def set_user(name, password):
    users = json.loads(USERS.read_text(encoding="utf-8")) if USERS.exists() else {}
    salt = secrets.token_bytes(16)
    users[name.strip().lower()] = {"salt": salt.hex(), "hash": hash_password(password, salt)}
    USERS.write_text(json.dumps(users), encoding="utf-8")

class AdministrationAccessDenied(Exception):
    pass

DEFAULT_WAREHOUSES = {
    "names": {"M": "المخزن الرئيسي", "A": "مخزن قطاع ١", "B": "مخزن قطاع ٢"},
    "parents": {"M": "", "A": "M", "B": "M"},
    "currencies": dict.fromkeys(("M", "A", "B"), "EGP"),
}

def administration_settings(state):
    state = state or {}
    warehouses = {key: defaults | dict(state.get(key, []))
                  for key, defaults in DEFAULT_WAREHOUSES.items()}
    suppliers = set(state.get("suppliers", [])) - {"Petty Cash", "مورد تجريبي"}
    projects = set(state.get("projects", [])) - {"طريق اوبارى غات"}
    imported = [row for row in state.get("entries", [])
                if row[3] == "رصيد افتتاحي" and str(row[2]).startswith("IMP-")]
    imported_assets = {(asset.get("code"), asset["src"]) for asset in state.get("assets", [])
                       if str(asset.get("src", "")).startswith("IMPA-")}
    return warehouses, suppliers, projects, dict(state.get("items", [])), state.get("imports", []), imported, imported_assets

def password_record(password, warehouse=""):
    salt = secrets.token_bytes(16)
    return {"salt": salt.hex(), "hash": hash_password(password, salt), "warehouse": warehouse}


ACCOUNT_MIGRATIONS = {"user1": ("user00", "M"), "user2": ("user01", "A"), "user3": ("user02", "B")}
ADMIN_USERS = {"user0", "user00"}


def accounts_for(state):
    if state and "accounts" in state:
        users = dict(state["accounts"])
        defaults = ("user0",)
    else:
        users = json.loads(USERS.read_text(encoding="utf-8")) if USERS.exists() else {}
        defaults = ("user0", "user00", "user01", "user02")
    for old_name, (name, warehouse) in ACCOUNT_MIGRATIONS.items():
        old_record = users.pop(old_name, None)
        if old_record and name not in users:
            users[name] = {**old_record, "warehouse": warehouse}
    for name in defaults:
        if name not in users:
            salt = hashlib.sha256(("RoadStores bootstrap " + name).encode()).digest()[:16]
            users[name] = {"salt": salt.hex(), "hash": hash_password("000000", salt),
                           "warehouse": {"user00": "M", "user01": "A", "user02": "B"}.get(name, "")}
    if "user00" in users:
        users["user00"] = {**users["user00"], "warehouse": "M"}
    return users


def check_login(name, password, accounts):
    record = accounts.get(name)
    salt = bytes.fromhex(record["salt"]) if record else b"\0" * 16
    ok = hmac.compare_digest(hash_password(password, salt), record["hash"] if record else "x")
    return record if ok else None


def session_identity(username, record):
    return (username, record["hash"], record.get("warehouse", ""))


def public_accounts(accounts):
    return [{"username": name, "warehouse": record.get("warehouse", "")}
            for name, record in sorted(accounts.items())]


class Conflict(Exception):
    pass

class Storage:
    def __init__(self, repo="", token="", local=None):
        self.api = f"https://api.github.com/repos/{repo}" if repo else ""
        self.token = token
        self.local = local or ROOT / "local-state.json"

    def request(self, path, payload=None):
        data = None if payload is None else json.dumps(payload).encode()
        request = Request(self.api + path, data=data, method="PUT" if data else "GET", headers={
            "Authorization": "Bearer " + self.token, "Accept": "application/vnd.github+json",
            "Content-Type": "application/json", "X-GitHub-Api-Version": "2022-11-28",
        })
        with urlopen(request, timeout=15) as response:
            return json.load(response)

    def load(self):
        if not self.api:
            if not self.local.exists():
                return "", None
            saved = json.loads(self.local.read_text(encoding="utf-8"))
            return saved["revision"], saved["state"]
        repo = self.request("")
        if not repo.get("private"):
            raise ValueError("المستودع لازم يكون Private.")
        try:
            result = self.request("/contents/roadstores-state.json")
        except HTTPError as error:
            if error.code == 404:
                return "", None
            raise
        return result["sha"], json.loads(base64.b64decode(result["content"]))

    def save(self, revision, state, can_manage_administration=True, preserve_receipts=False, warehouse="", preserve_accounts=False, identity=None, transfer_workflow=False):
        with LOCK:
            current, old_state = self.load()
            if identity:
                record = accounts_for(old_state).get(identity[0])
                if not record or session_identity(identity[0], record) != identity:
                    raise AdministrationAccessDenied("سجّل الدخول تاني بعد تغيير بيانات الحساب.")
            if not preserve_accounts:
                state = dict(state)
                state.pop("accounts", None)
                if old_state and "accounts" in old_state:
                    state["accounts"] = old_state["accounts"]
            if not preserve_receipts:
                state = dict(state)
                state.pop("permitReceipts", None)
                if old_state and "permitReceipts" in old_state:
                    state["permitReceipts"] = old_state["permitReceipts"]
            if not transfer_workflow:
                state = dict(state)
                state.pop("transferRequests", None)
                if old_state and "transferRequests" in old_state:
                    state["transferRequests"] = old_state["transferRequests"]
            if old_state == state:
                return current
            if current != revision:
                raise Conflict()
            if not can_manage_administration and administration_settings(old_state) != administration_settings(state):
                raise AdministrationAccessDenied("قسم الإدارة متاح لـ user0 وuser00 فقط.")
            if not transfer_workflow:
                check_direct_transfers(old_state, state)
            check_warehouse_delta(old_state, state, warehouse)
            if identity and identity[0] == "user00" and not preserve_receipts and not transfer_workflow:
                check_main_warehouse_registration(old_state, state)
            if not self.api:
                new = secrets.token_hex(16)
                tmp = self.local.with_suffix(".tmp")
                tmp.write_text(json.dumps({"revision": new, "state": state}, ensure_ascii=False), encoding="utf-8")
                os.replace(tmp, self.local)
                return new
            payload = {"message": "Save RoadStores test data",
                       "content": base64.b64encode(json.dumps(state, ensure_ascii=False).encode()).decode()}
            if revision:
                payload["sha"] = revision
            try:
                return self.request("/contents/roadstores-state.json", payload)["content"]["sha"]
            except HTTPError as error:
                if error.code in (409, 422):
                    latest, _ = self.load()
                    if latest != revision:
                        raise Conflict() from error
                raise

def permit_settings(state):
    page = (ROOT / "RoadStores.html").read_text(encoding="utf-8")
    catalog = json.loads(page.split('id="catalog-data">', 1)[1].split("</script>", 1)[0])
    warehouses = {k: defaults | dict(state.get(k, [])) for k, defaults in DEFAULT_WAREHOUSES.items()}
    return warehouses, {row[0] for row in catalog}


def post_permit(storage, username, payload, identity=None):
    operation_id = payload["id"]
    if not isinstance(operation_id, str) or not re.fullmatch(r"[0-9a-f-]{36}", operation_id):
        raise ValueError("Invalid operation identifier")
    request = payload["permit"]
    if not isinstance(request, dict):
        raise ValueError("Invalid permit")
    fingerprint = hashlib.sha256(json.dumps(request, sort_keys=True).encode()).hexdigest()
    key = username + ":" + operation_id
    for _ in range(6):
        revision, state = storage.load()
        if state is None:
            state = {"version": 1, "entries": [], "names": [], "parents": [],
                     "currencies": [], "items": [], "suppliers": [], "projects": []}
        if identity and identity[2] and str(request.get("from", "")).strip() != identity[2]:
            raise WarehouseScopeError("مخزن مصدر الإذن لازم يكون مخزنك المربوط بالحساب.")
        receipts = state.get("permitReceipts", {})
        if key in receipts:
            if receipts[key] != fingerprint:
                raise PermitError("معرّف العملية اتستخدم قبل كده ببيانات مختلفة.")
            return revision
        warehouses, catalog = permit_settings(state)
        updated = apply_permit(state, request, warehouses, catalog)
        queued = str(request.get("kind", "")).strip() == "تحويل"
        if queued:
            clean = {**request, **{field: str(request[field]).strip() for field in ("from", "to", "date", "number")}}
            updated = queue_transfer(state, key, "stock", clean["from"], clean["to"],
                                     username, clean, fingerprint)
        updated["permitReceipts"] = {**receipts, key: fingerprint}
        try:
            return storage.save(revision, updated, username in ADMIN_USERS, preserve_receipts=True,
                                identity=identity, transfer_workflow=queued)
        except Conflict:
            continue
    raise Conflict()


def change_transfer(storage, identity, payload):
    username, _, warehouse = identity
    action, key = payload["action"], payload["id"]
    if not isinstance(key, str):
        raise ValueError()
    for _ in range(6):
        revision, state = storage.load()
        if not state:
            raise PermitError("مفيش بيانات للتحويل.")
        requests = state.get("transferRequests", {})
        if action == "asset":
            if not re.fullmatch(r"[0-9a-f-]{36}", key):
                raise ValueError()
            request_key = username + ":" + key
            data = payload["asset"]
            if not isinstance(data, dict):
                raise ValueError()
            fingerprint = hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()
            previous = requests.get(request_key)
            if previous:
                if previous["fingerprint"] != fingerprint:
                    raise PermitError("معرّف الطلب اتستخدم ببيانات مختلفة.")
                return revision
            names = DEFAULT_WAREHOUSES["names"] | dict(state.get("names", []))
            _, clean = asset_transfer(state, data, names)
            if warehouse and clean["from"] != warehouse:
                raise WarehouseScopeError("مخزن مصدر الأصل لازم يكون مخزنك المربوط بالحساب.")
            updated = queue_transfer(state, request_key, "asset", clean["from"],
                                     clean["to"], username, clean, fingerprint)
        elif action in ("approve", "reject"):
            row = requests.get(key)
            if not row or warehouse != row["target"]:
                raise WarehouseScopeError("الموافقة أو الرفض من حساب المخزن المستلم فقط.")
            status = "approved" if action == "approve" else "rejected"
            if row["status"] == status:
                return revision
            if row["status"] != "pending":
                raise PermitError("الطلب ده اتراجع بالفعل.")
            updated = state
            if action == "approve":
                if row["kind"] == "stock":
                    warehouses, catalog = permit_settings(state)
                    updated = apply_permit(state, row["data"], warehouses, catalog)
                else:
                    names = DEFAULT_WAREHOUSES["names"] | dict(state.get("names", []))
                    updated = apply_asset_transfer(state, row["data"], names, key)
            decision = {**row, "status": status, "decidedBy": username,
                        "decidedOn": date.today().isoformat()}
            updated = {**updated, "transferRequests": {**requests, key: decision}}
        else:
            raise ValueError()
        try:
            return storage.save(revision, updated, identity=identity, transfer_workflow=True)
        except Conflict:
            continue
    raise Conflict()


def change_accounts(storage, identity, payload):
    if identity[0] != "user0":
        raise AdministrationAccessDenied("Responsibilities متاحة لحساب user0 فقط.")
    name = str(payload.get("username", "")).strip().lower()
    if name in ACCOUNT_MIGRATIONS:
        raise PermitError("استخدم أسماء الحسابات الجديدة.")
    if not re.fullmatch(r"[a-z0-9_.-]{1,40}", name):
        raise PermitError("اسم المستخدم لازم يكون بحروف إنجليزية أو أرقام.")
    revision, state = storage.load()
    state = state or {"version": 1, "entries": [], "names": [], "parents": [],
                      "currencies": [], "items": [], "suppliers": [], "projects": []}
    accounts = accounts_for(state)
    if payload.get("action") == "delete":
        if name == "user0":
            raise PermitError("حساب user0 الرئيسي لا يمكن حذفه.")
        if name not in accounts:
            raise PermitError("الحساب غير موجود.")
        del accounts[name]
    elif payload.get("action") == "save":
        warehouse = str(payload.get("warehouse", ""))
        password = str(payload.get("password", ""))
        names = DEFAULT_WAREHOUSES["names"] | dict(state.get("names", []))
        if name == "user0":
            warehouse = ""
        elif name == "user00":
            warehouse = "M"
        elif warehouse not in names:
            raise PermitError("اختار مخزن موجود للحساب.")
        previous = accounts.get(name)
        if len(password) > 128 or (password and len(password) < 6) or (not previous and not password):
            raise PermitError("الرقم السري للحساب الجديد لازم يكون 6 حروف أو أرقام على الأقل.")
        accounts[name] = password_record(password, warehouse) if password else {**previous, "warehouse": warehouse}
    else:
        raise ValueError()
    storage.save(revision, {**state, "accounts": accounts}, preserve_accounts=True, identity=identity)
    return public_accounts(accounts)


class Handler(BaseHTTPRequestHandler):
    def send(self, code, content, content_type="application/json; charset=utf-8", headers=None):
        self.send_response(code)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(content)

    def answer(self, code, body, headers=None):
        self.send(code, json.dumps(body, ensure_ascii=False).encode(), headers=headers)

    def token(self):
        cookie = http.cookies.SimpleCookie(self.headers.get("Cookie", "")).get("rs_auth")
        return cookie.value if cookie else ""

    def authed(self):
        return self.token() in SESSIONS

    def valid_host(self):
        return self.headers.get("Host") == f"127.0.0.1:{PORT}"

    def do_GET(self):
        if not self.valid_host() or urlsplit(self.path).path != "/":
            return self.answer(404, {})
        if not self.authed():
            page = (ROOT / "RoadStores.html").read_text(encoding="utf-8")
            return self.send(200, page.replace("<!-- ROADSTORES_SYNC -->", "<script>window.roadStoresLocked=true</script>", 1).encode(), "text/html; charset=utf-8")
        try:
            revision, state = self.server.storage.load()
        except (HTTPError, URLError, TimeoutError, ValueError) as error:
            message = f"GitHub HTTP {error.code}" if isinstance(error, HTTPError) else "راجع الاتصال وإعدادات المستودع الخاص."
            return self.answer(503, {"error": message})
        identity = SESSIONS.get(self.token())
        accounts = accounts_for(state)
        username = identity[0] if identity else ""
        record = accounts.get(username)
        if not record or session_identity(username, record) != identity:
            SESSIONS.pop(self.token(), None)
            return self.send(200, (ROOT / "RoadStores.html").read_text(encoding="utf-8").replace(
                "<!-- ROADSTORES_SYNC -->", "<script>window.roadStoresLocked=true</script>", 1).encode(), "text/html; charset=utf-8")
        public_state = {k: v for k, v in state.items() if k not in ("accounts", "transferRequests")} if state else None
        config = json.dumps({"username": username, "warehouse": identity[2],
                             "isMaster": username == "user0",
                             "accounts": public_accounts(accounts) if username == "user0" else [],
                             "requests": visible_requests(state, identity),
                             "canManageAdministration": username in ADMIN_USERS,
                             "revision": revision, "state": public_state, "session": SESSION,
                             "mode": "github" if self.server.storage.api else "local"}).replace("<", "\\u003c")
        html = (ROOT / "RoadStores.html").read_text(encoding="utf-8")
        self.send(200, html.replace("<!-- ROADSTORES_SYNC -->", "<script>window.roadStoresSync="+config+"</script>", 1).encode(), "text/html; charset=utf-8")

    def do_POST(self):
        if self.valid_host() and self.headers.get("Origin") == ORIGIN and self.path == "/login":
            return self.login()
        if self.valid_host() and self.headers.get("Origin") == ORIGIN and self.path == "/logout":
            SESSIONS.pop(self.token(), None)
            return self.answer(200, {"ok": True}, {"Set-Cookie": "rs_auth=; Max-Age=0; Path=/; HttpOnly; SameSite=Strict"})
        if (not self.valid_host() or self.path not in ("/state", "/permit", "/accounts", "/requests") or not self.authed() or self.headers.get("Origin") != ORIGIN
            or not secrets.compare_digest(self.headers.get("X-RoadStores-Session", ""), SESSION)):
            return self.answer(403, {"error": "الطلب مرفوض."})
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= LIMIT:
                return self.answer(413, {"error": "حجم البيانات خارج الحد المسموح."})
            payload = json.loads(self.rfile.read(size))
            identity = SESSIONS.get(self.token())
            if not identity:
                raise AdministrationAccessDenied("سجّل الدخول تاني.")
            username, _, warehouse = identity
            if self.path == "/accounts":
                return self.answer(200, {"accounts": change_accounts(self.server.storage, identity, payload)})
            if self.path == "/requests":
                return self.answer(200, {"revision": change_transfer(self.server.storage, identity, payload)})
            if self.path == "/permit":
                revision = post_permit(self.server.storage, username, payload, identity)
                return self.answer(200, {"revision": revision, "queued": str(payload["permit"].get("kind", "")).strip() == "تحويل"})
            state = payload["state"]
            if (not isinstance(payload["revision"], str) or not isinstance(state, dict)
                or state.get("version") != 1
                or any(not isinstance(state.get(key), list) for key in
                       ("entries", "names", "parents", "currencies", "items", "suppliers", "projects"))):
                raise ValueError()
            revision = self.server.storage.save(payload["revision"], state, username in ADMIN_USERS, warehouse="" if username == "user00" else warehouse, identity=identity)
            self.answer(200, {"revision": revision})
        except (ValueError, KeyError, TypeError, IndexError):
            self.answer(400, {"error": "بيانات الحفظ غير صالحة أو المستودع مش خاص."})
        except PermitError as error:
            self.answer(422, {"error": str(error), "field": error.field, "line": error.line})
        except (AdministrationAccessDenied, WarehouseScopeError) as error:
            self.answer(403, {"error": str(error)})
        except Conflict:
            self.answer(409, {"error": "في نسخة أحدث محفوظة. نزّل نسخة من تعديلاتك قبل إعادة فتح الصفحة."})
        except (OSError, TimeoutError) as error:
            message = f"GitHub HTTP {error.code}" if isinstance(error, HTTPError) else "تعذر الاتصال أو الكتابة."
            self.answer(503, {"error": message})

def login(self):
    try:
        size = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(size)) if 0 < size <= 2000 else {}
        name, password = str(payload.get("u", "")), str(payload.get("p", ""))
    except (ValueError, TypeError):
        return self.answer(400, {"error": "طلب غير صالح."})
    if time.time() < FAILS["until"]:
        return self.answer(429, {"error": "محاولات كتير غلط. استنى نصف دقيقة وجرّب تاني."})
    username = name.strip().lower()
    try:
        _, state = self.server.storage.load()
        record = check_login(username, password, accounts_for(state))
    except (OSError, ValueError):
        return self.answer(503, {"error": "تعذر قراءة الحسابات من مساحة البيانات."})
    if not record:
        FAILS["n"] += 1
        if FAILS["n"] >= 5:
            FAILS.update(n=0, until=time.time() + 30)
        return self.answer(401, {"error": "اسم المستخدم أو الرقم السرى غير صحيح."})
    FAILS["n"] = 0
    token = secrets.token_urlsafe(32)
    SESSIONS[token] = session_identity(username, record)
    self.answer(200, {"ok": True}, {"Set-Cookie": f"rs_auth={token}; Path=/; HttpOnly; SameSite=Strict"})

Handler.login = login

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--set-user":
        set_user(input("User name: "), getpass.getpass("Password (hidden): "))
        raise SystemExit("Saved to users.json")
    repo = input("Private GitHub repository (OWNER/REPO), Enter for local test: ").strip()
    if repo and not re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+", repo):
        raise SystemExit("Use OWNER/REPO.")
    token = (os.environ.get("ROADSTORES_GITHUB_TOKEN") or getpass.getpass("GitHub token (hidden): ")) if repo else ""
    if repo and not token:
        raise SystemExit("A GitHub token is required.")
    with ThreadingHTTPServer(("127.0.0.1", PORT), Handler) as server:
        server.storage = Storage(repo, token)
        print(ORIGIN, flush=True)
        webbrowser.open(ORIGIN)
        server.serve_forever()
