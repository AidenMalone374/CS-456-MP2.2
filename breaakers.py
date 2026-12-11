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



def test_user_lockout():
    user_a = requests.Session()
    for _ in range(5):
        login(user_a, "user1", "password")
    
    response_a = login(user_a, "user1", "user1pass")
    assert response_a.status_code == 429
    
    user_b = requests.Session()
    response_b = login(user_b, "user2", "user2pass")
    assert response_b.status_code == 303

def test_non_admin_restriction():
    user2 = requests.Session()
    assert login(user2, "user2", "user2pass").status_code == 303
    csrf = csrf_extract(user2.get(f'{BASE_URL}/items', timeout = TIMEOUT).text)
    
    item_delete = user2.post(
        f"{BASE_URL}/items/2/delete",
        data = {"_csrf": csrf},
        allow_redirects = False,
        timeout = TIMEOUT,
    )
    assert item_delete.status_code == 404
    
    revoke_sessions = user2.post(
        f"{BASE_URL}/admin/users/2/revoke-sessions",
        data = {"_csrf": csrf},
        allow_redirects = False,
        timeout = TIMEOUT
    )
    assert revoke_sessions.status_code == 403
    
def test_concurrent_session():
    session_a = requests.Session()
    session_b = requests.Session()
    assert login(session_a, "user2", "user2pass").status_code == 303
    assert login(session_b, "user2", "user2pass").status_code == 303
    
    csrf = csrf_extract(session_a.get(f"{BASE_URL}/profile", timeout = TIMEOUT).text)
    rvk = session_a.post(
        f"{BASE_URL}/profile/sessions/revoke-others",
        data = {"_csrf": csrf},
        allow_redirects = False,
        timeout = TIMEOUT,
    )
    assert rvk.status_code == 303
    
    assert session_a.get(f"{BASE_URL}/items", allow_redirects = False, timeout = TIMEOUT).status_code == 200
    rvk_check = session_b.get(f"{BASE_URL}/items", allow_redirects = False, timeout = TIMEOUT)
    assert rvk_check.status_code == 303
    assert "/login" in rvk_check.headers.get("Location", "")
