---
title: Clients
---

# Client Misconfigurations

These auditors consider misconfigurations in OIDC Clients configured in Keycloak.
These OIDC clients are used by other applications to interact with Keycloak, authenticate users, obtain and exchange access tokens, and perform other tasks.

!!! important

    As kcwarden can only audit the configuration of Keycloak, it cannot make any statements about the security of the
    *applications* that use these OIDC clients, and whether their use of the clients is secure.

## PublicClientsMustEnforcePKCE

This auditor checks if public clients (clients that cannot securely store credentials) are enforcing the use of Proof Key for Code Exchange (PKCE).
PKCE adds an additional layer of security, especially important for public clients, to mitigate authorization code interception attacks.
Its use is strongly recommended, as it protects against several types of attacks.
It should be implemented by the client and enforced on the Keycloak server.
The only allowed value is `S256`, as this is the only secure mode of PKCE.

## ConfidentialClientShouldEnforcePKCE

While PKCE is primarily recommended for public clients, this auditor verifies if confidential clients (clients that can securely store credentials) also enforce PKCE.
Enforcing PKCE for confidential clients provides an extra security measure, safeguarding against certain attack vectors.

## ClientShouldDisableImplicitGrantFlow

This auditor identifies OIDC clients within Keycloak that have the implicit grant flow enabled.
The implicit grant flow is discouraged because it exposes the access token in the URL.
This exposure can lead to vulnerabilities, such as access token leakage or replay attacks.
Instead, the "Authorization Code" flow (referred to as "Standard Flow" in Keycloak) is recommended.
The implicit flow should be disabled to prevent these security risks and ensure the confidentiality and integrity of the access token.

## PublicClientShouldDisableDirectAccessGrants

This auditor focuses on identifying OIDC clients, specifically public clients within Keycloak, that have the direct access grant flow enabled.
The direct access grant flow, known in OAuth as the resource owner password credentials grant, poses significant security risks by requiring clients to handle user credentials directly.
This not only increases the attack surface for credential exposure but also often conflicts with advanced authentication mechanisms such as two-factor authentication (2FA) methods, including WebAuthN or SMS tokens.
Given these considerations, the direct access grant flow should be explicitly disabled for all clients, especially for public clients.
Public clients are particularly vulnerable as they can be used by anyone, not just the client's rightful users, making the misuse of direct access grants a significant concern.

!!! info

    While some systems may use this flow for obtaining tokens for technical users, it's recommended to use
    Keycloak's _service accounts_ feature as a more secure and intended alternative for such use cases.

## ConfidentialClientShouldDisableDirectAccessGrants

This auditor targets confidential OIDC clients within Keycloak that have enabled the direct access grant flow.
The direct access grant flow, also known in OAuth 2.0 as the resource owner password credentials grant, poses significant security risks.
It requires clients to directly handle user credentials, substantially increasing the vulnerability of these credentials to exposure outside of Keycloak's managed authentication environment.
Moreover, this flow often cannot be integrated with two-factor authentication (2FA) methods, such as WebAuthN or SMS tokens, potentially undermining modern security practices.

While the use of direct access grants might seem less perilous for confidential clients, due to the requirement of a client secret for interaction, the fundamental security concerns remain.
The exposure of user credentials outside a controlled environment and the potential bypass of advanced authentication mechanisms advise against the use of this
flow for any client type, public or confidential.

!!! info

    While some systems may use this flow for obtaining tokens for technical users, it's recommended to use Keycloak's '
    service accounts' feature as a more secure and intended alternative for such use cases.

## ClientAuthenticationViaMTLSOrJWTRecommended

This auditor evaluates whether confidential OIDC clients within Keycloak are using Federated JWT, mutual TLS (mTLS), or signed JWTs for client authentication, as opposed to the default _shared client secret_ method.
Confidential clients are those that can securely hold credentials, making them responsible for authenticating to Keycloak to access its features.
While using a shared client secret is common, it's recommended to opt for more secure authentication methods such as Federated JWT, mTLS, or signed JWTs.
Federated JWT is currently the most recommended approach, enabling token-based trust relationships via OIDC, SPIFFE/SPIRE, or Kubernetes Service Accounts without long-lived credentials.
These methods provide enhanced security by ensuring that client credentials are not exposed and are authenticated in a manner that is both secure and verifiable.
This recommendation aligns with best practices for securing OAuth clients and protecting resource access.
For more detailed guidance on implementing these recommended authentication methods, refer to the Keycloak documentation.
If switching to these methods is impossible in your setup, you can silence this auditor in the configuration.

## ClientMustNotUseUnencryptedNonlocalRedirectUri

This auditor checks for OIDC clients that transmit authorization responses over unencrypted connections, a practice strongly discouraged due to the sensitivity of the data involved, such as the OAuth Response Code.
To safeguard this data, `redirect_uri`s must be configured to use HTTPS URIs exclusively, or, in the case of native applications, a localhost address.
This measure is crucial for protecting authorization responses from potential exposure and interception.
The auditor evaluates OIDC clients with active flows utilizing `redirect_uri`s, specifically those with standard or implicit flows enabled, ensuring they adhere to these security standards.
It focuses on identifying and reporting clients that use `http` in their redirect URIs for non-local addresses, as these present a significant security risk.
Localhost addresses (`localhost`, `127.0.0.1`, `::1`) using `http` are considered exceptions due to their nature.

## ClientUsesCustomRedirectUriScheme

This auditor identifies OIDC clients that use custom protocol schemes in their `redirect_uri` configurations, diverging from the standard `http://` or `https://`.
Authorization responses, which include sensitive data such as the OAuth Response Code, must be securely managed to prevent unauthorized exposure.
The employment of custom protocols, especially when integrating with mobile apps on smartphones (like `myapp://login`), introduces a potential security risk.

## ClientHasUndefinedBaseDomainAndSchema

This auditor checks if OIDC clients have undefined or insufficiently specified redirect URI schemes, which cannot be effectively audited.
Redirect URIs are critical for ensuring the security of OAuth response codes and must be protected from exposure.
Ideally, the `redirect_uri` should be an HTTPS URI or, for native applications, a localhost address.
This auditor identifies clients where the redirect URI, in combination with the client's root URL, does not adequately define the scheme used.
This often indicates that a fully qualified domain name, including the scheme (e.g., 'https://example.com/login'), is not defined for either the client root URL or the redirect URIs.
To address this issue, clients should specify clear redirect URIs with proper schemes to enhance security.

## ClientHasUndefinedBaseDomainAndSchemaInPostLogoutRedirectUri

This auditor checks if OIDC clients have undefined or insufficiently specified `post_logout_redirect_uri` schemes.
After an RP-initiated logout, the OpenID Provider redirects the user back to the Relying Party using a URI from the client's registered `post_logout_redirect_uris`.
According to the [OIDC RP-Initiated Logout specification](https://openid.net/specs/openid-connect-rpinitiated-1_0.html#ClientMetadata), these URIs should use the HTTPS scheme.
This auditor identifies clients where a `post_logout_redirect_uri`, in combination with the client's root URL, does not resolve to a fully qualified address with a defined scheme.
The specification requires the OpenID Provider to redirect to one of the registered `post_logout_redirect_uris` values; a URI without a defined scheme cannot be successfully resolved, and Keycloak will display an "invalid redirect uri" error page instead of redirecting the user back to the application.
To address this issue, clients should specify fully qualified `post_logout_redirect_uris` including the scheme (e.g., `https://example.com/logout`).

## ClientShouldNotUseWildcardRedirectURI

This auditor focuses on identifying OIDC clients within Keycloak that use wildcard characters in their `redirect_uri` configurations.
Authorization responses, which include sensitive data such as the OAuth Response Code, require secure handling to prevent unauthorized disclosure.
The use of wildcards in redirect URIs introduces security risks by potentially allowing responses to be redirected to unintended or malicious URLs, thus compromising the confidentiality and integrity of the exchanged data.

The recommendation is to avoid wildcards in `redirect_uri` settings whenever possible to ensure that authorization responses are directed to explicitly trusted and predefined locations.
If the use of a wildcard is absolutely necessary for a client's operation, it should be employed with the greatest possible specificity to limit the scope of acceptable redirect destinations (e.g., `https://example.com/login/token/*` instead of `https://example.com/*`), thereby reducing the attack surface for data leakage or redirection attacks.

Clients found to employ wildcards in their redirect URIs are flagged for review.
Administrators are encouraged to refine these configurations, removing or narrowing the use of wildcards, to enhance the security of OAuth flows and protect sensitive information inherent to the authorization process.
Once a client has been reviewed, further warnings for it can be silenced using the tool configuration.

## ClientHasErroneouslyConfiguredWildcardURI

This auditor identifies clients with dangerously configured redirect URIs that potentially allow redirects to arbitrary domains, posing a significant security risk.
In OAuth, redirect URIs are crucial for directing the user-agent back to the application with the authorization code.
Keycloak mandates specifying allowed redirect URIs to prevent unauthorized redirects.
However, a configuration error like specifying a wildcard in the domain part of the redirect URI (e.g., `https://example.com*`) instead of after a path delimiter (e.g., `https://example.com/*`) could let an attacker specify a malicious domain that still matches the configured pattern (e.g., `https://example.com.attacker.com/`).

## ClientMustNotUseGlobalWildcardURI

This auditor identifies clients with dangerously configured redirect URIs that potentially allow redirects to arbitrary URIs, posing a significant security risk.
In OAuth, redirect URIs are crucial for directing the user-agent back to the application with the authorization code.
Keycloak mandates specifying allowed redirect URIs to prevent unauthorized redirects.
However, a configuration error like specifying a global wildcard as redirect URI (i.e., `*`) instead of a domain with a path (e.g., `https://example.com/oidc-callback`) could let an attacker specify an arbitrary URI that always matches the configured pattern.
For instance, this significantly simplifies phishing attacks since the attackers can leverage the legitimate login to redirect to their own application to steal authorization codes and, if the client is public, also the tokens of their victims.

## ClientMustNotUseGlobalWildcardPostLogoutRedirectURI

This auditor identifies OIDC clients whose post-logout redirect URIs contain a global wildcard (i.e., `*`).
After an RP-initiated logout, Keycloak redirects the user to the requested `post_logout_redirect_uri` if it matches one of the client's registered post-logout redirect URIs.
A global wildcard accepts any URI, which turns the logout endpoint into an open redirect: an attacker can send a logout link that starts on the trusted Keycloak domain and ends on a site of their choosing, e.g., for phishing.
Unlike the login redirect, no authorization code or token is sent along, which is why this is reported with a lower severity than `ClientMustNotUseGlobalWildcardURI`.
To address this issue, set the post-logout redirect URIs to specific URIs (e.g., `https://example.com/logged-out`).

## ClientWithServiceAccountAndOtherFlowEnabled

This auditor examines confidential OIDC clients that have service accounts enabled alongside other authorization flows, such as standard, implicit, or direct access grants.
Typically, confidential clients with service accounts are used solely for server-to-server interactions via the service account.
In these scenarios, enabling additional authorization flows may not be necessary and could potentially increase the client's attack surface.

The recommendation is to disable any extraneous flows for clients primarily used for service accounts.
This audit generates informational findings to highlight clients where service accounts and additional flows are simultaneously active, prompting a review to ensure that this configuration aligns with the intended use of the client.

If a client is intentionally using both service accounts and other authorization flows for valid use cases, the finding can be disregarded.
However, we would still recommend splitting the functionality into two clients whenever possible, to avoid the chance of misconfigurations leading to overprivileged tokens.

## UsingNonDefaultUserAttributesInClientsWithoutUserProfilesFeatureIsDangerous

This auditor identifies a critical configuration issue where Keycloak clients use custom user attributes without enabling the User Profiles feature.
Keycloak permits the addition of custom attributes to user accounts beyond the default ones like name, email, and phone number.
However, by default, users can edit their own attributes, which pose a risk if these attributes contain sensitive information used in external systems, such as customer numbers linking Keycloak accounts to other databases.

The use of custom user attributes without restrictions is hazardous because it allows users to alter information that external systems rely on for important operations or access control decisions.
This practice must be avoided to ensure the integrity of the data shared across integrated systems.

To mitigate this risk, Keycloak introduced the User Profiles feature, allowing administrators to define policies that restrict the user's ability to edit specific attributes.
This auditor flags clients that use custom user attributes without activating the User Profiles feature, signaling a potential security vulnerability.
It encourages the use of the User Profiles feature to securely manage user attributes and prevent unauthorized modifications, as detailed in Keycloak's documentation.

Note that this auditor might generate false-positives when the attribute is imported via LDAP user federation and set to read-only there.

!!! info

    The user profiles feature was an experimental feature for many versions of Keycloak that was disabled by default. It was
    enabled by default for newly created realms starting with Keycloak version 24.

## ClientWithDefaultOfflineAccessScope

This auditor warns against clients that include the `offline_access` scope in their default client scopes within Keycloak, and that have refresh tokens enabled.
The `offline_access` scope grants the use of offline tokens, which are an extended and more potent form of refresh tokens.
Offline tokens maintain user login sessions for extended periods, often lasting several months, and are typically used by native applications (e.g., mobile apps) or for server-to-server connections that require access to a user's account in the user's absence.

While offline tokens are beneficial for certain use cases, their inclusion as a default scope for clients that do not require such extended access poses a significant security risk.
If an offline token is compromised, it could allow an attacker to maintain unauthorized access to a user's account for an extended period, potentially bypassing regular session expiration mechanisms.

Clients should be carefully reviewed to ensure that the use of offline tokens is genuinely necessary for their operation.
If not required, it is advisable to remove the `offline_access` scope from the default client scopes, disable refresh tokens for the client, and/or adjust the configuration to mitigate the potential security risks associated with long-lived access tokens.
This auditor aims to highlight clients with potentially unnecessary default offline access to prompt a security review and adjustment of their configuration.

## ClientWithOptionalOfflineAccessScope

This auditor alerts on Keycloak clients that have the `offline_access` scope set as an optional client scope, and that have refresh tokens enabled.
The `offline_access` scope grants applications the ability to use offline tokens, which are enhanced versions of refresh tokens with significantly longer lifespans.
These tokens are especially useful for applications requiring prolonged access to a user's account without active user participation, such as mobile applications or server-to-server communications.

However, the inclusion of the `offline_access` scope, even as an optional one, raises security concerns for clients that do not require such extended access capabilities.
The potential exposure of offline tokens poses a risk of long-term unauthorized access to user accounts if these tokens are compromised.

Clients leveraging the `offline_access` scope should undergo a thorough review to ensure the necessity of this capability for their functionality.
If the use of offline tokens is not required, it's recommended to either remove this scope from the list of optional scopes, disable refresh tokens to prevent the issuance of offline tokens, or adjust the client's configuration to ensure that the use of offline tokens aligns with the security requirements and operational needs.
This warning aims to prompt a reevaluation of the need for offline access, advocating for tighter control and minimization of potential security vulnerabilities associated with long-lived token usage.

## ClientWithFullScopeAllowed

This auditor identifies Keycloak clients configured with the 'full scope allowed' setting enabled.
In Keycloak, scopes dictate the breadth of information and roles appended to an access token.
Adhering to the principle of least privilege is crucial in access token configuration, ensuring tokens are granted only the permissions necessary for their intended tasks.

When _full scope allowed_ is activated for a client, Keycloak bypasses the scoped limitations and indiscriminately includes all user roles in the token, effectively treating it as if all possible scopes were granted.
This configuration can lead to the issuance of access tokens with excessive privileges, escalating the risk of unauthorized actions if such tokens were to be compromised.

The finding prompts a review of client configurations, encouraging administrators to specifically tailor access token scopes to match the minimal requirements of each client.
Adjusting the scope settings to disable _full scope allowed_ mitigates the risk associated with overly permissive tokens, aligning with best practices for secure token management.

## ClientHasNoRedirectUris

The auditor triggers if the list of allowed redirect URIs is unexpectedly empty.
Using Keycloak's administration UI, this is not even possible to set (only via direct admin API calls). 
Keycloak will throw an error when trying to authenticate with this client using the Standard or Implicit flows.

## ClientAccessTokenLifespanTooLong

The auditor triggers if a client sets an override for the access token lifespan
and if the value is too long.
See the realm auditor [AccessTokenLifespanTooLong](./realm.md#AccessTokenLifespanTooLong) for details.

## ClientWebOriginsMustNotUseWildcard

This auditor checks if OIDC clients allow all origins for CORS requests by setting `webOrigins` to `*`.
While the wildcard value is technically valid, it disables the browser's same-origin policy for this client, permitting any website to send cross-origin requests to it.
This can expose the client to cross-site request forgery and data exfiltration from malicious websites.
Instead, `webOrigins` should explicitly list only the origins that are legitimately allowed to interact with the client.

## ClientWebOriginsMustBeValid

This auditor checks if the `webOrigins` entries configured for a client are valid origins as defined by [RFC 6454](https://datatracker.ietf.org/doc/html/rfc6454#section-3.2).
Keycloak uses the `webOrigins` setting to control which origins are permitted for CORS requests.
Each entry must be of the form `scheme://host` or `scheme://host:port`, without a path, query string, or fragment component.
Invalid entries are silently ignored by Keycloak, which can lead to unexpected CORS failures that are difficult to diagnose.

The special Keycloak values `+` (inherit allowed origins from the configured redirect URIs) and `*` (allow all origins) are accepted without a finding.
If no `webOrigins` are configured, the auditor produces no findings.

## ClientSessionIdleTimeoutNotSetWhileSsoSessionIdleTimeoutTooLong

This auditor flags OIDC clients that silently inherit a long SSO session idle timeout because no session idle timeout is configured at either the realm or client level.

When the realm `ssoSessionIdleTimeout` exceeds 1 hour, client sessions remain active for that full duration unless constrained by a dedicated `clientSessionIdleTimeout` at the realm level, or a `client.session.idle.timeout` override on the individual client.
If neither is configured, affected clients — and their associated refresh tokens — remain valid for the entire SSO session idle timeout period without any independent cap.

This auditor triggers when `ssoSessionIdleTimeout > 3600s` (1 hour) and either:

- no realm-level `clientSessionIdleTimeout` is set (value is `0`) and the client has no `client.session.idle.timeout` attribute override set (value is `0` or absent), or
- the client has a `client.session.idle.timeout` override set that is not shorter than `ssoSessionIdleTimeout`.

If no client override is set but a realm-level `clientSessionIdleTimeout` is configured, the realm-level value applies and is covered by [SsoSessionIdleTimeoutExceedsClientSessionIdleTimeout](./realm.md#SsoSessionIdleTimeoutExceedsClientSessionIdleTimeout).

The recommended remediation is either to configure a `clientSessionIdleTimeout` at the realm level (see [SsoSessionIdleTimeoutExceedsClientSessionIdleTimeout](./realm.md#SsoSessionIdleTimeoutExceedsClientSessionIdleTimeout)), or to set a client-specific `client.session.idle.timeout` override for this client directly.

## SamlClientWithAssertionSignatureDisabled

This auditor identifies SAML clients configured to issue tokens without signing the Assertion block. By default, Keycloak might not enforce signing of the specific assertion element within the SAML response.

This configuration allows for Token Forgery or Signature Exclusion attacks. If the Service Provider (SP) accepts unsigned assertions, an attacker could capture the XML, modify the NameID (username) or Roles, Base64 encode it, and potentially impersonate any user or escalate privileges. To prevent this, the saml.assertion.signature attribute should be set to true, ensuring Keycloak cryptographically signs the assertion block.

## SamlClientWithEncryptionDisabled

This auditor checks if the SAML client is configured to encrypt the SAML Assertion. When disabled, the SAML Assertion is transmitted as a standard Base64 encoded XML string, effectively in cleartext. The absence of encryption leads to Information Disclosure, as intermediaries can easily read Personally Identifiable Information (PII) contained in the assertion.

## SamlClientWithoutOneTimeUseCondition

This auditor detects if the <OneTimeUse> condition is omitted from SAML Assertions issued by Keycloak. While the Service Provider (SP) is technically responsible for tracking used Assertion IDs (jti) to prevent replay attacks, relying solely on the SP is risky if the SP is stateless or has a flushed cache.

Keycloak should be configured to explicitly add the OneTimeUse condition to the assertion. This acts as a critical defense-in-depth measure against SAML Token Replay attacks. If an attacker steals a token, this condition signals to the SP that the token must not be accepted more than once, enforcing stricter validation rules.

## SamlClientWithClientSignatureDisabled

This auditor verifies if Keycloak is configured to validate the digital signature of the AuthnRequest sent by the Service Provider. If this check (saml.client.signature) is disabled, Keycloak will process login requests from the SP without verifying their authenticity.

This misconfiguration exposes the system to AuthnRequest Spoofing and Login CSRF. An attacker could generate a fake login request, potentially forcing a victim to log into an attacker-controlled account. Furthermore, if the AssertionConsumerServiceURL is not strictly validated elsewhere, an attacker could alter the request to redirect the token to a malicious location. Keycloak should always be configured to require and verify client signatures for SAML requests.

## SamlClientWithWeakSignatureAlgorithm

This auditor scans SAML clients for the use of weak signature algorithms, specifically RSA_SHA1 or DSA_SHA1. Although these algorithms were standards in the past, they are now considered cryptographically weak and are deprecated in modern security standards.

Using these algorithms leaves the signing process vulnerable to collision attacks, potentially allowing attackers to forge signatures. It is strongly recommended to update the saml.signature.algorithm to a stronger standard, such as RSA_SHA256 or higher, to ensure the cryptographic integrity of the SAML exchange.

## SamlClientShouldNotUseWildcardRedirectURI

This auditor identifies SAML clients that utilize wildcard characters `/*` at the end of their configured Redirect URIs (Assertion Consumer Service URLs). For example, a configuration like `https://example.com/*` is considered dangerous. Wildcards in this context facilitate Open Redirect vulnerabilities and Token Theft. It allows Keycloak to redirect the user (and the SAML artifact) to any subdirectory or path under the specified domain. If the application running on that domain has an open redirect vulnerability or allows user-generated content, an attacker could manipulate the URL to steal the authorization code or SAML artifact. Redirect URIs should be explicit and specific to prevent unauthorized redirection.

## SamlClientHasErroneouslyConfiguredWildcardURI

This auditor is the SAML counterpart to [ClientHasErroneouslyConfiguredWildcardURI](#clienthaserroneouslyconfiguredwildcarduri) and identifies SAML clients with dangerously misconfigured Assertion Consumer Service (ACS) URLs that potentially allow SAML assertions to be sent to arbitrary domains.

Keycloak uses the configured ACS URLs as an allowlist to validate where SAML assertions may be redirected after authentication.
A configuration error like placing a wildcard in the domain part of the URL (e.g., `https://example.com*`) instead of after a path delimiter (e.g., `https://example.com/*`) allows any domain that begins with the specified prefix to match.
For example, `https://example.com*` would also match `https://example.com.attacker.tk`, enabling an attacker to redirect SAML assertions — including session-establishing identity claims — to a server under their control.
This is almost always an unintentional misconfiguration rather than a deliberate choice, hence the Critical severity.
