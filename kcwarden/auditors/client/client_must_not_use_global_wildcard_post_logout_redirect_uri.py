from kcwarden.api.auditor import ClientAuditor
from kcwarden.auditors.client.client_must_not_use_global_wildcard_uri import ClientMustNotUseGlobalWildcardURI
from kcwarden.custom_types.keycloak_object import Client
from kcwarden.custom_types.result import Severity

# Keycloak special value: inherit post-logout redirect URIs from the client's redirect URIs,
# which ClientMustNotUseGlobalWildcardURI already audits.
_KEYCLOAK_INHERIT = "+"


class ClientMustNotUseGlobalWildcardPostLogoutRedirectURI(ClientAuditor):
    # Lower than the login-side Critical: no authorization code or token is sent to the target,
    # but any site can still be reached through the client's trusted logout link (open redirect).
    DEFAULT_SEVERITY = Severity.Medium
    SHORT_DESCRIPTION = "Erroneously configured post-logout redirect URI allows any URIs for redirects"
    LONG_DESCRIPTION = (
        "After an RP-initiated logout, Keycloak redirects the user to the post_logout_redirect_uri requested by "
        "the client, as long as it matches one of the client's registered post-logout redirect URIs. "
        "In this case, a post-logout redirect URI was set to a global wildcard (*), so any URI is accepted. "
        "This turns the logout endpoint into an open redirect: an attacker can craft a logout link that starts "
        "on the trusted Keycloak domain and ends on a site of their choosing, which is useful for phishing. "
        "The post-logout redirect URIs should be set to specific URIs (e.g. 'https://example.com/logged-out')."
    )
    REFERENCE = "https://openid.net/specs/openid-connect-rpinitiated-1_0.html#RedirectionAfterLogout"

    def should_consider_client(self, client: Client) -> bool:
        return (
            super().should_consider_client(client) and not client.is_realm_specific_client() and client.is_oidc_client()
        )

    def audit_client(self, client: Client):
        for uri in client.get_resolved_post_logout_redirect_uris():
            if uri == _KEYCLOAK_INHERIT:
                continue
            # Keycloak validates post-logout redirects with the same RedirectUtils.verifyRedirectUri as logins
            # (LogoutEndpoint), so the login-side definition of a global wildcard applies unchanged.
            if ClientMustNotUseGlobalWildcardURI.redirect_uri_is_global_wildcard(uri):
                yield self.generate_finding(client, additional_details={"post_logout_redirect_uri": uri})
