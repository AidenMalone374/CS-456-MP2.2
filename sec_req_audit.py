import os
import re 
import requests

BASE_URL = os.getenv("TARGET_URL", "http://127.0.0.1:8000").rstrip("/")
COOKIE_NAME = os.getenv("SESSION_COOKIE", "sid")
TIMEOUT = 5

def csrf_extract(html: str) -> str:
    match = re.search(r'name=["\']_csrf["\'][^>]*value=["\']([^"\']+)["\']', html)
    if not match:
        match = re.search(r'value=["\']([^"\']+)["\'][^>]*name=["\']_csrf["\']', html)
    assert match, "Missing csrf"
    return match.group(1)

def login(session: requests.Session, username: str, password: str) -> requests.Response:
    session.get(f"{BASE_URL}/login", allow_redirects = False, timeout = TIMEOUT)
    return session.post(
        f"{BASE_URL}/login",
        data = {"username": username, "password": password},
        allow_redirects = False,
        timeout = TIMEOUT,
    )
    
# Requirement Verification

# unauthenticated redirects and whoami

def test_sr1():
    john_doe = requests.Session()
    whoami = john_doe.get(f"{BASE_URL}/api/whoami", timeout = TIMEOUT)
    
    assert whoami.status_code == 200
    assert whoami.json().get("authenticated") is False
    
    for path in ("/items", "/profile", "/admin"):
        response = john_doe.get(f"{BASE_URL}{path}", allow_redirects = False, timeout = TIMEOUT)
        assert response.status_code == 303
        assert "/login" in response.headers.get("Location", "")

# admin 403 and cross-user item access 404

def test_sr2():
    
    print("creating new session and logging in as user1.\n")
    user1 = requests.Session()
    assert login(user1, "user1", "user1pass").status_code == 303
    print("login as user1 successful. \n")
    
    print("requesting admin dashboard as user1. \n")
    pseudo_admin = user1.get(f"{BASE_URL}/admin", allow_redirects = False, timeout = TIMEOUT)
    assert pseudo_admin.status_code == 403
    print ("admin dashboard retrieval successful. \n")
    
    print("requesting item owned by user2. \n")
    user2_request = user1.get(f"{BASE_URL}/items/4", allow_redirects = False, timeout = TIMEOUT)
    assert user2_request.status_code == 404
    assert "Toner" not in user2_request.text


# logout invalidates replayed session

def test_sr3():
    user1 = requests.Session()
    assert login(user1, "user1", "user1pass").status_code == 303
    
    sid_capture = user1.cookies.get(COOKIE_NAME)
    assert sid_capture
    
    items_pg = user1.get(f"{BASE_URL}/items", timeout = TIMEOUT)
    csrf = csrf_extract(items_pg.text)
    
    # logout
    logout_request = user1.post(
        f"{BASE_URL}/logout",
        data = {"_csrf": csrf},
        allow_redirects = False,
        timeout = TIMEOUT
    )
    assert logout_request.status_code == 303
    
    replay = requests.Session()
    replay.cookies.set(COOKIE_NAME, sid_capture, domain="127.0.0.1", path = "/")
    
    replay_request = replay.get(f"{BASE_URL}/items", allow_redirects = False, timeout = TIMEOUT)
    assert replay_request.status_code == 303
    assert "/login" in replay_request.headers.get("Location", "")
    

# new login replaces session cookies

def test_sr4():
    sesh = requests.Session()
    planted_cookie = "planted_cookie_0987654321meow"
    sesh.cookies.set(COOKIE_NAME, planted_cookie, domain = "127.0.0.1", path = "/")
    
    response = login(sesh, "user1", "user1pass")
    assert response.status_code == 303
    assert "httponly" in response.headers.get("Set-Cookie", "").lower()
    assert "samesite=lax" in response.headers.get("Set-Cookie", "").lower()
    assert sesh.cookies.get(COOKIE_NAME) != planted_cookie


# parameterized queries and server-side ownership

def test_sr5():
    user1 = requests.Session()
    assert login(user1, "user1", "user1pass").status_code == 303
    
    pg = user1.get(f"{BASE_URL}/items", timeout = TIMEOUT)
    csrf = csrf_extract(pg.text)
    
    request = user1.post(
        f"{BASE_URL}/items",
        data = {
            "name": "' OR '1'='1",
            "quantity": "3",
            "owner_id": "2",
            "role": "admin",
            "_csrf": csrf,
        },
        allow_redirects = False,
        timeout = TIMEOUT,
    )
    assert request.status_code == 303