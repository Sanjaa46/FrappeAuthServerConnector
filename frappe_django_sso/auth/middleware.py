import frappe
from frappe import _
from frappe_django_sso.auth.token_validator import validate_token
from frappe_django_sso.auth.user_manager import get_or_create_user

def oauth_authenticate():
    req = frappe.local.request

    if frappe.session.user and frappe.session.user != "Guest":
        return

    auth = req.headers.get("Authorization")
    if not auth:
        return

    if not auth.startswith("Bearer "):
        frappe.throw(_("Invalid Authorization header"), frappe.AuthenticationError)

    token = auth.split(" ", 1)[1]

    user_info = validate_token(token)
    if not user_info:
        frappe.throw(_("Invalid or expired token"), frappe.AuthenticationError)

    user = get_or_create_user(user_info)

    frappe.set_user(user)
    frappe.session.user = user
