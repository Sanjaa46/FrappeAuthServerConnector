import frappe
from frappe.custom.doctype.custom_field.custom_field import create_custom_fields

def execute():
    """Setup SSO custom fields on User doctype"""
    
    custom_fields = {
        "User": [
            {
                "fieldname": "sso_section",
                "label": "SSO Details",
                "fieldtype": "Section Break",
                "insert_after": "last_active"
            },
            {
                "fieldname": "sso_user_id",
                "label": "SSO User ID",
                "fieldtype": "Data",
                "insert_after": "sso_section",
                "read_only": 1,
                "unique": 1
            },
            {
                "fieldname": "last_sso_login",
                "label": "Last SSO Login",
                "fieldtype": "Datetime",
                "insert_after": "sso_user_id",
                "read_only": 1
            }
        ]
    }
    
    create_custom_fields(custom_fields, update=True)
    
    frappe.db.commit()
    
    print("✓ SSO custom fields created successfully")