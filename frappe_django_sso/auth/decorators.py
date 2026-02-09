import frappe
from functools import wraps
from frappe_django_sso.auth.token_validator import validate_request

def require_oauth_token(fn):
    """
    Decorator to require valid OAuth token for API endpoints.
    
    Usage:
        @frappe.whitelist(allow_guest=True)
        @require_oauth_token
        def get_books():
            # frappe.session.user is already set
            return frappe.get_all("Book")
    """
    @wraps(fn)
    def wrapper(*args, **kwargs):
        # Validate token and set user
        validate_request()
        
        # Call the actual function
        return fn(*args, **kwargs)
    
    return wrapper