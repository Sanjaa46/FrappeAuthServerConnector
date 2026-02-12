import frappe
import requests
from frappe_django_sso.config.settings import validate_sso_config
from frappe_django_sso.auth.utils import create_user


def validate_sso_token():
    """
    Frappe auth_hooks handler.
    Called on EVERY request AFTER Frappe's built-in auth runs.

    Logic:
    1. If Frappe already authenticated the user (via session cookie,
       or Frappe OAuth token from los_login) → do nothing.
    2. If user is still Guest AND there's a Bearer token → try validating
       it as a Django SSO JWT via introspection.
    3. If valid → provision user if needed, set frappe.session.user.
    """

    # ── Guard: skip if already authenticated ──
    if frappe.session.user and frappe.session.user != "Guest":
        return  # Frappe already handled it (los_login token, session cookie, etc.)

    # ── Extract Bearer token ──
    auth_header = frappe.get_request_header("Authorization")
    if not auth_header or not auth_header.startswith("Bearer "):
        return  # No token → remain Guest (normal for guest-allowed endpoints)

    token = auth_header.split(" ", 1)[1].strip()
    if not token:
        return

    # ── Validate against Django SSO ──
    settings = validate_sso_config()
    sso_url = settings["server_url"]
    client_id = settings["client_id"]
    client_secret = settings["client_secret"]

    if not all([sso_url, client_id, client_secret]):
        return  # SSO not configured → skip

    try:
        resp = requests.post(
            f"{sso_url}/introspect",
            data={"token": token},
            auth=(client_id, client_secret),
            timeout=5,
        )
    except Exception:
        frappe.log_error("SSO introspection request failed", frappe.get_traceback())
        return

    if resp.status_code != 200:
        return

    data = resp.json()
    if not data.get("active"):
        return  # Token is invalid/expired → remain Guest

    # ── Token is valid! Resolve user ──
    phone = data.get("phone")
    sub = data.get("sub")

    if not phone:
        # Try to get phone from userinfo endpoint
        try:
            info_resp = requests.get(
                f"{sso_url}/userinfo",
                headers={"Authorization": f"Bearer {token}"},
                timeout=5,
            )
            if info_resp.status_code == 200:
                info = info_resp.json()
                phone = info.get("phone")
                username = username or info.get("username")
        except Exception:
            pass

    if not phone:
        frappe.log_error(f"SSO token valid but no phone. sub={sub}", "SSO Auth")
        return

    # ── Provision user if needed ──
    if not frappe.db.exists("User", {"mobile_no": phone}):
        create_user(phone)

    user_doc = frappe.get_doc("User", {"mobile_no": phone})
    if not user_doc.enabled:
        return  # Disabled user → remain Guest

    # ── Set the authenticated user ──
    frappe.set_user(user_doc.name)

