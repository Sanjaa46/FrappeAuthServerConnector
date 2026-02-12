import frappe
import re
from frappe.model.naming import getseries

def normalize_phone(phone: str) -> str:
    """Дотооддоо үргэлж нэг хэлбэртэй барихын тулд ЗӨВХӨН тоонуудыг үлдээнэ."""
    return re.sub(r"\D", "", (phone or "").strip())

def check_user(phone):
    p = normalize_phone(phone)
    return (
        frappe.db.get_value("User", {"mobile_no": p}, "name")
        or frappe.db.get_value("User", {"phone": p}, "name")
        or None
    )


def create_user(phone):
    try:
        p = normalize_phone(phone)
        if not p:
            return None

        existing = check_user(p)
        if existing:
            return existing

        seq = getseries("OCUSR", 7)
        email = f"u{seq}@omnicapital.mn"

        user = frappe.get_doc({
            "doctype": "User",
            "email": email,
            "first_name": p,
            "mobile_no": p,
            "phone": p,
            "user_type": "Website User",
            "send_welcome_email": 0,
            "enabled": 1,
        }).insert(ignore_permissions=True)

        if frappe.db.exists("Role", "Customer"):
            user.add_roles("Customer")

        return user.name
    except Exception:
        frappe.log_error("Create user error", frappe.get_traceback())
        return None