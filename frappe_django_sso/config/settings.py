import frappe

def get_sso_settings():
    return {
        "server_url": frappe.conf.get("sso_server_url", "http://localhost:8000"),
        "client_id": frappe.conf.get("sso_client_id"),
        "client_secret": frappe.conf.get("sso_client_secret"),
        "redirect_uri": frappe.conf.get("sso_redirect_uri", "http://localhost:8080/sso/callback"),
        "scopes": frappe.conf.get("sso_scopes", "openid profile email"),
        
        # Endpoints
        "authorize_endpoint": "/authorize",
        "token_endpoint": "/token",
        "userinfo_endpoint": "/userinfo",
        "logout_endpoint": "/logout",
    }

def validate_sso_config():
    settings = get_sso_settings()
    
    required = ["client_id", "client_secret"]
    missing = [key for key in required if not settings.get(key)]
    
    if missing:
        frappe.throw(
            f"Missing SSO configuration: {', '.join(missing)}. "
            f"Please add to site_config.json"
        )
    
    return settings