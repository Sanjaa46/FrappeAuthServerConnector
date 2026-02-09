import frappe

def get_sso_settings():
    return {
        "server_url": frappe.conf.get("sso_server_url", "http://localhost:8000"),
        "client_id": frappe.conf.get("sso_client_id"),
        "client_secret": frappe.conf.get("sso_client_secret"),
        "introspect_endpoint": "/introspect",
    }


def validate_sso_config():
    """Validate required SSO configuration"""
    settings = get_sso_settings()
    
    required = ["client_id", "client_secret"]
    missing = [key for key in required if not settings.get(key)]
    
    if missing:
        frappe.throw(
            f"Missing SSO configuration: {', '.join(missing)}. "
            f"Add to site_config.json"
        )
    
    return settings