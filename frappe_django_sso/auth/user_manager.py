import frappe
from frappe import _
from frappe.utils import now

def get_or_create_user(user_info):
    """
    Get or create Frappe user linked to SSO user.
    
    Args:
        user_info: Dict with sso_user_id, username, email from token validation
    
    Returns:
        str: Frappe user email
    """
    sso_user_id = user_info.get("sso_user_id")
    email = user_info.get("email") or user_info.get("username")
    username = user_info.get("username")
    
    if not sso_user_id:
        frappe.throw(_("SSO user ID not provided in token"))
    
    # Try to find user by SSO ID
    user_email = frappe.db.get_value("User", {"sso_user_id": sso_user_id}, "name")
    
    if user_email:
        # User exists, update last login
        update_user_last_login(user_email)
        return user_email
    
    # User doesn't exist, check if email exists
    if email and frappe.db.exists("User", email):
        # Link existing user to SSO
        link_user_to_sso(email, sso_user_id)
        return email
    
    # Create new user
    return create_sso_user(sso_user_id, username, email)


def create_sso_user(sso_user_id, username, email):
    """Create a new Frappe user linked to SSO"""
    
    if not email:
        # Generate email from SSO user ID if not provided
        email = f"sso_{sso_user_id}@example.com"
    
    user = frappe.get_doc({
        "doctype": "User",
        "email": email,
        "first_name": username or sso_user_id,
        "username": username,
        "sso_user_id": sso_user_id,
        "last_sso_login": now(),
        "enabled": 1,
        "send_welcome_email": 0,
        "user_type": "System User"
    })
    
    user.insert(ignore_permissions=True)
    
    # Assign default roles (customize based on your needs)
    # DO NOT assign System Manager by default!
    assign_default_roles(user)
    
    frappe.db.commit()
    
    return user.name


def link_user_to_sso(user_email, sso_user_id):
    """Link existing Frappe user to SSO user ID"""
    frappe.db.set_value("User", user_email, "sso_user_id", sso_user_id)
    update_user_last_login(user_email)
    frappe.db.commit()


def update_user_last_login(user_email):
    """Update last SSO login timestamp"""
    frappe.db.set_value("User", user_email, "last_sso_login", now())


def assign_default_roles(user):
    """
    Assign default roles to new SSO users.
    Customize this based on your application needs.
    """
    # Example: assign basic roles
    # You can implement role mapping from SSO claims here
    
    default_roles = ["Library Member"]  # Adjust based on your app
    
    for role in default_roles:
        if frappe.db.exists("Role", role):
            user.add_roles(role)