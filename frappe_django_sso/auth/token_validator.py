# frappe_django_sso/auth/token_validator.py

import frappe
import requests
import base64
from frappe import _
from frappe_django_sso.config.settings import get_sso_settings

def extract_bearer_token(request=None):
    """
    Extract Bearer token from Authorization header.
    """
    if request is None:
        request = frappe.request
    
    auth_header = request.headers.get("Authorization")
    
    if not auth_header:
        return None
    
    parts = auth_header.split()
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1]
    
    return None


def validate_token(token):
    """
    Validate access token with Django SSO server via introspection endpoint.
    Returns user info if valid, None if invalid.
    """
    settings = get_sso_settings()
    introspect_url = f"{settings['server_url']}{settings['introspect_endpoint']}"
    
    # Prepare Basic Auth for client authentication
    client_auth = base64.b64encode(
        f"{settings['client_id']}:{settings['client_secret']}".encode()
    ).decode()
    
    try:
        response = requests.post(
            introspect_url,
            data={"token": token},
            headers={
                "Authorization": f"Basic {client_auth}",
                "Content-Type": "application/x-www-form-urlencoded"
            },
            timeout=5
        )
        
        if response.status_code != 200:
            frappe.log_error(
                f"Token introspection failed: {response.status_code} {response.text}",
                "SSO Token Validation"
            )
            return None
        
        token_info = response.json()
        
        # Check if token is active
        if not token_info.get("active"):
            return None
        
        return {
            "sso_user_id": token_info.get("sub"),
            "username": token_info.get("username"),
            "email": token_info.get("email"),
            "client_id": token_info.get("client_id"),
            "scope": token_info.get("scope"),
        }
        
    except requests.RequestException as e:
        frappe.log_error(
            f"Token validation request failed: {str(e)}",
            "SSO Token Validation"
        )
        return None


def validate_request():
    """
    Main validation function to be called by API endpoints.
    Validates the Bearer token and sets frappe.session.user
    
    Usage in your custom app API:
    
    @frappe.whitelist(allow_guest=True)
    def get_books():
        from frappe_django_sso.auth.token_validator import validate_request
        validate_request()  # This sets frappe.session.user
        
        # Now you can use frappe.session.user
        books = frappe.get_all("Book", fields=["name", "title"])
        return books
    """
    # Extract token from request
    token = extract_bearer_token()
    
    if not token:
        frappe.throw(
            _("Missing Authorization header with Bearer token"),
            frappe.AuthenticationError
        )
    
    # Validate token with SSO server
    user_info = validate_token(token)
    
    if not user_info:
        frappe.throw(
            _("Invalid or expired access token"),
            frappe.AuthenticationError
        )
    
    # Get or create Frappe user linked to SSO user
    from frappe_django_sso.auth.user_manager import get_or_create_user
    frappe_user_email = get_or_create_user(user_info)
    
    # Set the user in frappe session
    frappe.set_user(frappe_user_email)
    
    return frappe_user_email