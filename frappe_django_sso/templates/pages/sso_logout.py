import frappe

def get_context(context):
    """
    Context for SSO logout page.
    """
    context.no_cache = 1
    context.show_sidebar = False
    
    # Check if already logged out
    if frappe.session.user == "Guest":
        context.already_logged_out = True
    
    return context
