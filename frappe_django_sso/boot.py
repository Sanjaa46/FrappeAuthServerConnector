import frappe
from frappe_django_sso.config.settings import get_sso_settings

def get_bootinfo(bootinfo):
    """Extend boot info with SSO configuration"""
    bootinfo.sso_enabled = True
    bootinfo.sso_server_url = get_sso_settings().get("server_url")