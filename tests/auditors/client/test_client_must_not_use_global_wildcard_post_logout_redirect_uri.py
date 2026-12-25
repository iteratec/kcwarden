import pytest
from unittest.mock import Mock

from kcwarden.auditors.client.client_must_not_use_global_wildcard_post_logout_redirect_uri import (
    ClientMustNotUseGlobalWildcardPostLogoutRedirectURI,
)


class TestClientMustNotUseGlobalWildcardPostLogoutRedirectURI:
    @pytest.fixture
    def auditor(self, database, default_config):
        instance = ClientMustNotUseGlobalWildcardPostLogoutRedirectURI(database, default_config)
        instance._DB = Mock()
        return instance

    @pytest.mark.parametrize(
        "is_oidc,is_realm_specific,expected",
        [
            (True, False, True),  # standard OIDC client
            (False, False, False),  # non-OIDC client excluded
            (True, True, False),  # realm-specific client excluded
        ],
    )
    def test_should_consider_client(self, mock_client, auditor, is_oidc, is_realm_specific, expected):
        mock_client.is_oidc_client.return_value = is_oidc
        mock_client.is_realm_specific_client.return_value = is_realm_specific
        assert auditor.should_consider_client(mock_client) == expected

    @pytest.mark.parametrize(
        "post_logout_uris,expected_findings",
        [
            ([], []),  # nothing configured
            (["+"], []),  # inherited from redirect URIs, audited by ClientMustNotUseGlobalWildcardURI
            (["https://example.com/logged-out"], []),  # specific URI
            (["https://example.com/*"], []),  # path wildcard, not global
            (["*"], ["*"]),  # global wildcard
            (["https://*"], ["https://*"]),  # any https host
            (["https://example.com/logged-out", "*"], ["*"]),  # only the wildcard entry is reported
        ],
    )
    def test_audit_client(self, mock_client, auditor, post_logout_uris, expected_findings):
        mock_client.get_resolved_post_logout_redirect_uris.return_value = post_logout_uris
        reported = [
            result.to_dict()["additional_details"]["post_logout_redirect_uri"]
            for result in auditor.audit_client(mock_client)
        ]
        assert reported == expected_findings
