import frappe
import requests
import secrets
import hashlib
import base64
from frappe import _
from frappe.utils import now
from urllib.parse import urlencode
from frappe_django_sso.config.settings import validate_sso_config

class PKCEHelper:
    """PKCE (Proof Key for Code Exchange) implementation."""
    @staticmethod
    def generate_code_verifier():
        return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode('utf-8').rstrip('=')
    
    @staticmethod
    def generate_code_challenge(verifier):
        digest = hashlib.sha256(verifier.encode('utf-8')).digest()
        return base64.urlsafe_b64encode(digest).decode('utf-8').rstrip('=')

class DjangoOAuthClient:
    def __init__(self):
        self.settings = validate_sso_config()
        self.server_url = self.settings["server_url"]
        
    
    def get_authorization_url(self):
        """
        Generate OAuth authorization URL with PKCE.
        Returns: authorization_url
        """
        
        # Generate PKCE parameters
        code_verifier = PKCEHelper.generate_code_verifier()
        code_challenge = PKCEHelper.generate_code_challenge(code_verifier)
        state = secrets.token_urlsafe(32)
        
        # Store in session for callback verification
        frappe.local.cookie_manager.set_cookie(
            "oauth_state", state
        )
        frappe.local.cookie_manager.set_cookie(
            "code_verifier", code_verifier
        )
        
        # Build authorization URL
        params = {
            "client_id": self.settings["client_id"],
            "redirect_uri": self.settings["redirect_uri"],
            "response_type": "code",
            "scope": self.settings["scopes"],
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256"
        }
        
        auth_url = f"{self.server_url}{self.settings['authorize_endpoint']}?{urlencode(params)}"
        return auth_url

    def exchange_code_for_token(self, code, state):
        """
        Exchange authorization code for access token.
        """
        
        # Verify state
        stored_state = frappe.local.request.cookies.get("oauth_state")
        if not stored_state or stored_state != state:
            frappe.throw(_("Invalid state parameter. Possible CSRF attack."))

        #  Get code_verifier from cookie
        code_verifier = frappe.local.request.cookies.get("code_verifier")
        if not code_verifier:
            frappe.throw(_("Missing code verifier. Please try logging in again."))
        
        # Exchange code for token
        token_url = f"{self.server_url}{self.settings['token_endpoint']}"
        
        data = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.settings["redirect_uri"],
            "client_id": self.settings["client_id"],
            "code_verifier": code_verifier
        }
        
        try:
            response = requests.post(
                token_url,
                json=data,
                headers={"Accept": "application/json"},
                timeout=10
            )
            response.raise_for_status()
            
            tokens = response.json()
            
            # Clear PKCE cookie
            frappe.local.cookie_manager.delete_cookie("oauth_state")
            frappe.local.cookie_manager.delete_cookie("code_verifier")
            
            return tokens
        except requests.RequestException as e:
            frappe.log_error(f"Token exchange failed: {str(e)}", "SSO Token Exchange Error")
            frappe.throw(_("Failed to authenticate with SSO server. Please try again."))
    
    def get_user_info(self, access_token):
        """
        Get user info from Auth Server using access token.
        """
        user_info_url = f"{self.server_url}{self.settings['userinfo_endpoint']}"
        
        try:
            response = requests.get(
                user_info_url,
                headers={
                    "Authorization": f"Bearer {access_token}",
                    "Accept": "application/json"
                },
                timeout=10
            )
            response.raise_for_status()
            return response.json()
        except requests.RequestException as e:
            frappe.log_error(f"User info retrieval failed: {str(e)}", "SSO User Info Error")
            frappe.throw(_("Failed to retrieve user information from SSO server. Please try again."))
    
    def logout(self, post_logout_redirect_uri=None):
        """
        Generate logout URL to log the user out of the SSO server.
        """
        logout_url = f"{self.server_url}{self.settings['logout_endpoint']}"
        
        params = {
            "client_id": self.settings["client_id"]
        }
        
        if post_logout_redirect_uri:
            params["post_logout_redirect_uri"] = post_logout_redirect_uri
        
        return f"{logout_url}?{urlencode(params)}"
    
    
def create_or_update_user(userinfo, access_token, refresh_token):
    """
    Create or update a Frappe user from SSO user info.
    Links SSO user ID to Frappe user.
    """
    sso_user_id = userinfo.get("sub")
    email = userinfo.get("email")
    username = userinfo.get("username")
    
    if not email:
        frappe.throw(_("Email not provided by SSO server."))
    
    # Check if user with this SSO ID already exists
    user_name = frappe.db.get_value("User", {"sso_user_id": sso_user_id})
    
    if not user_name:
        # Check if a user with the same email exists
        user_name = frappe.db.get_value("User", {"email": email})
    
    if user_name:
        # Update existing user
        user = frappe.get_doc("User", user_name)
        user.sso_user_id = sso_user_id
        user.last_sso_login = now()
        user.save(ignore_permissions=True)
    else:
        # Create new user with minimal permissions
        user = frappe.get_doc({
            "doctype": "User",
            "email": email,
            "first_name": username or email.split("@")[0],
            "username": username,
            "sso_user_id": sso_user_id,
            "last_sso_login": now(),
            "send_welcome_email": 0,
            "enabled": 1,
            "user_type": "System User"  # Can access API
        })
        user.insert(ignore_permissions=True)
        
        # DO NOT add System Manager role automatically
        # Roles should be assigned manually or via custom logic
    
    frappe.db.commit()
    return user.name

@frappe.whitelist(allow_guest=True)
def initiate_sso_login():
    """
    Endpoint to initiate SSO login. Redirects user to SSO authorization URL.
    """
    client = DjangoOAuthClient()
    auth_url = client.get_authorization_url()
    
    return {
        "redirect_to": auth_url
    }


@frappe.whitelist(allow_guest=True)
def handle_sso_callback(code, state):
    """
    Handle OAuth callback after user authorization.
    NOTE: This creates a temporary Frappe session for the user.
    Frontend apps should use the access_token directly from Django SSO,
    NOT rely on Frappe session cookies.
    """
    client = DjangoOAuthClient()
    
    # Exchange code for tokens
    tokens = client.exchange_code_for_token(code, state)
    access_token = tokens.get("access_token")
    refresh_token = tokens.get("refresh_token")
    
    # Get user information
    userinfo = client.get_user_info(access_token)
    
    # Create or update Frappe user
    user_name = create_or_update_user(userinfo, access_token, refresh_token)
    
    # Login the user into Frappe (creates a session cookie)
    frappe.local.login_manager.login_as(user_name)
    
    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "Bearer",
        "user": {
            "email": userinfo.get("email"),
            "username": userinfo.get("username"),
            "sso_user_id": userinfo.get("sub")
        }
    }

@frappe.whitelist(allow_guest=True)
def sso_logout():
    """
    Complete SSO logout flow:
    1. Get current user's session info
    2. Logout from Frappe
    3. Redirect to Django SSO logout
    """
    try:
        settings = validate_sso_config()
        
        site_url = frappe.utils.get_url()
        post_logout_redirect = f"{site_url}/sso/login"
        
        sso_logout_url = f"{settings['server_url']}{settings['logout_endpoint']}"
        sso_logout_url += f"?post_logout_redirect_uri={post_logout_redirect}"
        sso_logout_url += f"&client_id={settings['client_id']}"

        # Logout from Frappe
        frappe.local.login_manager.logout()
        
        frappe.local.cookie_manager.delete_cookie("sid")
        frappe.local.cookie_manager.delete_cookie("user_id")
        
        return {
            "success": True,
            "redirect_to": sso_logout_url,
            "message": "Logged out successfully"
        }
    except Exception as e:
        frappe.log_error(f"SSO logout error: {str(e)}", "SSO Logout")
        frappe.local.login_manager.logout()
        return {
            "success": True,
            "redirect_to": "/sso/login",
            "message": "Partial logout complete."
        }

def sso_login_override(*args, **kwargs):
    """
    Override Frappe's default login to redirect to SSO login.
    This is used when SSO is the only authentication method.
    """
    return initiate_sso_login()

def on_session_creation(login_manager):
    """Hook called when Frappe session is created"""
    # You can add custom logic here if needed
    frappe.log_error("Session created for user: " + login_manager.user, "SSO Session Creation")
    pass

    
    
    
    
    