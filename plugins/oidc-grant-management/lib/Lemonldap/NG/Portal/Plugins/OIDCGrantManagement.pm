package Lemonldap::NG::Portal::Plugins::OIDCGrantManagement;

# FAPI Grant Management for OAuth 2.0
# https://openid.net/specs/fapi-grant-management.html
#
# Adds:
#   * `grant_management_action` parameter on /oauth2/authorize
#     (`create` / `update` / `replace`)
#   * `grant_id` field in token responses
#   * RESTful endpoint at /oauth2/{grant_management_uri}/{grant_id}
#     - GET    => return JSON description of the grant
#     - DELETE => revoke the grant
#   * Discovery fields `grant_management_actions_supported` and
#     `grant_management_endpoint`
#
# Grants are stored as a dedicated session kind. The grant id is the LLNG
# session id, so client-presented grant_ids resolve straight to a session
# lookup with no search-by-attribute.
#
# DELETE only removes the grant session. Codes and tokens keep the grant_id
# they were issued under, and restoreOnTokenEndpoint refuses to turn any of
# them into another token once that grant is gone. Introspection reports the
# access tokens of a revoked grant as inactive. The handler, /userinfo and the
# resource servers that verify JWTs locally still accept them until they
# expire.

use strict;
use Mouse;
use JSON;
use Lemonldap::NG::Common::JWT qw(getAccessTokenSessionId getJWTPayload);
use Lemonldap::NG::Common::Session;
use Lemonldap::NG::Portal::Main::Constants qw(
  PE_OK
  PE_ERROR
  PE_SENDRESPONSE
);

our $VERSION = '2.24.0';

extends 'Lemonldap::NG::Portal::Lib::OIDCPlugin';

use constant SESSION_KIND     => 'OIDCGrant';
use constant DATA_KEY         => '_grant_ctx';
use constant SUPPORTED_ACTIONS => [qw(create update replace)];
use constant TOKEN_EXCHANGE_GRANT =>
  'urn:ietf:params:oauth:grant-type:token-exchange';

use constant hook => {
    oidcGotRequest                    => 'parseGrantManagementParam',
    oidcGenerateCode                  => 'materializeGrantAndStoreOnCode',
    oidcGotTokenRequest               => 'restoreOnTokenEndpoint',
    oidcGenerateRefreshToken          => 'storeOnRefresh',
    oidcGotOnlineRefresh              => 'bindRefreshSession',
    oidcGotOfflineRefresh             => 'bindRefreshSession',
    oidcGenerateTokenResponse         => 'echoGrantId',
    oidcGenerateAccessTokenSession    => 'addGrantIdToAccessTokenSession',
    oidcGenerateAccessToken           => 'addGrantIdToAccessToken',
    oidcGenerateIDToken               => 'addGrantIdToIdToken',
    oidcGenerateIntrospectionResponse => 'addGrantIdToIntrospection',
    oidcGenerateMetadata              => 'advertiseEndpoint',
};

sub init {
    my ($self) = @_;
    return unless $self->SUPER::init;

    my $uri = $self->conf->{oidcServiceMetaDataGrantManagementURI}
      || 'grants';

    # Register the RESTful endpoint at /<oidc-path>/<uri>/<grant_id>.
    # The PSGI router supports `:name` to capture path components into
    # request params (cf. Lemonldap::NG::Common::PSGI::Router doc).
    $self->addUnauthRoute(
        $self->oidc->path => {
            $uri => {
                ':grant_id' => 'handleGrantEndpoint',
            }
        },
        [ 'GET', 'DELETE' ],
    );
    return 1;
}

# ---------------------------------------------------------------------------
# Hooks on /oauth2/authorize

# Parameters of the request, when the URL must not be read: once the client
# pushed (RFC 9126 section 4) or signed (RFC 9101 section 6.3) its request, only
# those values count. Returns undef for a plain request.
sub _protectedParameters {
    my ( $self, $req, $oidc_request ) = @_;
    my $loaded = $self->p->loadedModules;
    my $uri    = $oidc_request->{request_uri} // '';

    # oidc-par and oidc-jar call this plugin back once the request is known,
    # whatever the plugin order.
    return { _pending => 1 }
      if $uri =~ /\Aurn:ietf:params:oauth:request_uri:/
      and $loaded->{'Lemonldap::NG::Portal::Plugins::OIDCPushedAuthRequest'};
    if ( $uri or $oidc_request->{request} ) {
        return $oidc_request if $oidc_request->{_requestObjectApplied};
        return { _pending => 1 }
          if $loaded->{'Lemonldap::NG::Portal::Plugins::OIDCJar'}
          and !$oidc_request->{_jarRequestProcessed};
        return $self->_readRequestObject($oidc_request);
    }
    return $oidc_request->{_parResolved} ? $oidc_request : undef;
}

# Without oidc-jar, the core only reads the request object after the
# oidcGotRequest hook. Read it now, with the same checks. An unusable object
# gives no parameter: the core refuses the request.
sub _readRequestObject {
    my ( $self, $oidc_request ) = @_;
    my $rp = $self->oidc->getRP( $oidc_request->{client_id} // '' )
      or return {};

    # Keep the object that was read: the core must not fetch another one
    if ( my $uri = $oidc_request->{request_uri} ) {
        return {}
          unless $self->oidc->isUriAllowedForRP( $uri, $rp,
            'oidcRPMetaDataOptionsRequestUris', 1 );
        my $jwt = $self->oidc->getRequestJWT( $uri, $rp ) or return {};
        $oidc_request->{request} = $jwt;
        delete $oidc_request->{request_uri};
    }

    my $claims =
      eval { $self->oidc->decodeJWT( $oidc_request->{request}, undef, $rp ) };
    return {} unless ref $claims eq 'HASH';
    return { map { $_ => $claims->{$_} } grep { !/^_/ } keys %$claims };
}

# Hook: oidcGotRequest
# Parse `grant_management_action` and `grant_id` from the request, validate
# against the per-RP mode, and stash on $req->data->{DATA_KEY} so the rest
# of the flow can act on it.
sub parseGrantManagementParam {
    my ( $self, $req, $oidc_request ) = @_;

    my $client_id = $oidc_request->{client_id} or return PE_OK;
    my $rp = $self->oidc->getRP($client_id) or return PE_OK;
    my $mode = $self->oidc->rpOptions->{$rp}
      ->{oidcRPMetaDataOptionsGrantManagement} // '';

    # A pushed or signed request is resolved by oidc-par or oidc-jar, maybe
    # later in the same hook chain. Until then the request is not known:
    # neither enforce the required mode nor reject a browser-side value. They
    # call this hook back, whatever the plugin order.
    my $params = $self->_protectedParameters( $req, $oidc_request );
    return PE_OK if $params and $params->{_pending};

    # Once the request is resolved, only its values are valid: never fall back
    # to the front-channel parameters.
    my $action =
        $params
      ? $params->{grant_management_action}
      : $oidc_request->{grant_management_action}
      // $req->param('grant_management_action');
    my $grant_id =
        $params
      ? $params->{grant_id}
      : $oidc_request->{grant_id} // $req->param('grant_id');

    # Defensive: drop any context an earlier hook may have stored, so a
    # resolved request without an action cannot reuse a browser-side value.
    unless ( defined $action and length $action ) {
        delete $req->data->{ &DATA_KEY };

        # If the RP requires Grant Management, every authorize MUST carry an
        # action. In `allowed` mode the action is strictly opt-in: requests
        # without `grant_management_action` produce no `grant_id`. (The FAPI
        # draft has gone back and forth on whether `create` is the implicit
        # default; this plugin currently treats absence as "no grant", which
        # is also what the test suite asserts.)
        if ( $mode eq 'required' ) {
            $self->logger->error(
                "OIDCGrantManagement: RP `$rp` requires grant_management_action "
                  . "and the request did not provide one" );
            return PE_ERROR;
        }
        return PE_OK;
    }

    return PE_OK unless $mode eq 'allowed' or $mode eq 'required';

    unless ( grep { $_ eq $action } @{ &SUPPORTED_ACTIONS } ) {
        $self->logger->error(
            "OIDCGrantManagement: unsupported grant_management_action "
              . "`"
              . _forLog($action)
              . "` (only "
              . join( '/', @{ &SUPPORTED_ACTIONS } )
              . " are supported)" );
        return PE_ERROR;
    }

    # The grant is materialized in materializeGrantAndStoreOnCode, which the
    # core only fires on the authorization code flow. On implicit and hybrid
    # flows the action would be accepted and never applied: refuse it, so the
    # client knows the grant did not change. The materialized flag checked in
    # addGrantIdToAccessToken is a second guard.
    my $response_type = $oidc_request->{response_type};
    if (    defined $response_type
        and length $response_type
        and $response_type ne 'code' )
    {
        $self->logger->error(
            "OIDCGrantManagement: grant_management_action is only supported on "
              . "the authorization code flow (got response_type "
              . "`"
              . _forLog($response_type)
              . "` for RP $rp)" );
        return PE_ERROR;
    }

    if ( $action ne 'create' ) {
        unless ($grant_id) {
            $self->logger->error(
                "OIDCGrantManagement: action `$action` requires grant_id" );
            return PE_ERROR;
        }
        my $grant = $self->_loadGrant($grant_id);
        unless ($grant) {
            $self->logger->error(
                "OIDCGrantManagement: grant `"
                  . _forLog($grant_id)
                  . "` not found" );
            return PE_ERROR;
        }
        if ( $grant->data->{client_id} ne
            ( $self->oidc->rpOptions->{$rp}->{oidcRPMetaDataOptionsClientID}
                || '' ) )
        {
            $self->logger->error(
                "OIDCGrantManagement: grant `$grant_id` belongs to a "
                  . "different client" );
            return PE_ERROR;
        }
    }

    $req->data->{ &DATA_KEY } = {
        action       => $action,
        grant_id     => $grant_id,
        rp           => $rp,
        materialized => 0,
    };
    return PE_OK;
}

# Hook: oidcGenerateCode
# Materialize the grant NOW (during /authorize) so the grant_id is known
# before any access token is built. For action=create or default, mint a
# fresh session whose id IS the grant_id. For update/replace, merge the
# requested scope/details into the existing grant. Persist the resulting
# grant_id on the code session so the back-channel /oauth2/token call can
# read it.
sub materializeGrantAndStoreOnCode {
    my ( $self, $req, $oidc_request, $rp, $code_payload ) = @_;
    my $ctx = $req->data->{ &DATA_KEY } or return PE_OK;

    # The core fires this hook on the authorization code flow only. Keep a
    # guard in case that changes: implicit and hybrid flows must not end up
    # with a grant that the plugin cannot apply.
    my $response_type = $oidc_request->{response_type};
    if (    defined $response_type
        and length $response_type
        and $response_type ne 'code' )
    {
        $self->logger->error(
            "OIDCGrantManagement: cannot materialize a grant outside the "
              . "authorization code flow (response_type `"
              . _forLog($response_type)
              . "`)" );
        return PE_ERROR;
    }

    # oidc-rar applies its per-RP rules in its own oidcGenerateCode hook,
    # whose order relative to this one is not guaranteed. Apply them now when
    # they have not run yet: never record authorization_details in the grant
    # that oidc-rar refuses. Its own hook runs the same rules again
    # afterwards, which is harmless.
    if ( my $details = $req->data->{_rar_details} ) {
        my $rar = $self->p->loadedModules
          ->{'Lemonldap::NG::Portal::Plugins::OIDCRichAuthRequest'};
        if ( $rar and $rar->can('enforceRules') ) {
            if ( $req->data->{_rar_unchecked} ) {
                return PE_ERROR
                  unless $rar->enforceRules( $req, $rp, $details );
            }
        }
        else {

            # oidc-rar is older than this plugin: its rules cannot run here
            # and its own hook may run after this one. Fail closed instead of
            # recording details that may be refused afterwards.
            $self->logger->error(
                "OIDCGrantManagement: oidc-rar is too old to enforce the "
                  . "authorization_details rules before storing the grant" );
            return PE_ERROR;
        }
    }

    my $action    = $ctx->{action};
    my $grant_id  = $ctx->{grant_id};
    my $client_id =
      $self->oidc->rpOptions->{$rp}->{oidcRPMetaDataOptionsClientID};
    my $sub =
         $req->sessionInfo->{ $self->conf->{whatToTrace} }
      || $req->userData->{ $self->conf->{whatToTrace} }
      || '';
    my $scope = $code_payload->{scope} || '';
    my $rar   = $req->data->{_rar_details};   # set by oidc-rar if loaded
    my $ttl = $self->conf->{oidcServiceGrantExpiration} || 7776000;

    if ( $action eq 'create' ) {
        my $session = $self->oidc->getOpenIDConnectSession(
            undef,
            &SESSION_KIND,
            noCache => 1,
            ttl     => $ttl,
            info    => {
                rp                    => $rp,
                client_id             => $client_id,
                sub                   => $sub,
                scope                 => $scope,
                authorization_details => _rarToSession($rar),
                created_at            => time,
                last_used_at          => time,
            }
        );
        return PE_OK unless $session;
        $grant_id = $session->id;
    }
    elsif ($grant_id) {
        my $grant = $self->_loadGrant($grant_id) or do {
            $self->logger->error(
                "OIDCGrantManagement: grant `$grant_id` vanished between "
                  . "parse and code generation" );
            return PE_ERROR;
        };

        # Subject check: a client presenting a stolen `grant_id` must NOT
        # be able to update/replace another user's grant. The user is
        # authenticated by the time oidcGenerateCode fires, so we can
        # compare the grant owner against the current session.
        my $grant_sub = $grant->data->{sub} // '';
        if ( length $grant_sub and $grant_sub ne $sub ) {
            $self->logger->error(
                "OIDCGrantManagement: grant `$grant_id` is owned by a "
                  . "different subject (got `$sub`, expected `$grant_sub`)"
            );
            return PE_ERROR;
        }

        my %merged_scope =
          map { $_ => 1 } split /\s+/, $grant->data->{scope} || '';

        # `authorization_details` (RFC 9396, set by oidc-rar when active)
        # follows the same semantics as `scope`:
        #   - update  => union of existing + new entries (deduped by `type`)
        #   - replace => entries from the current request only
        my $existing_rar = _rarFromSession( $grant->data );
        my $new_rar;
        if ( $action eq 'update' ) {
            $merged_scope{$_} = 1 for split /\s+/, $scope;
            $new_rar = _mergeRar( $existing_rar, $rar );
        }
        elsif ( $action eq 'replace' ) {
            %merged_scope = map { $_ => 1 } split /\s+/, $scope;
            $new_rar = $rar;
        }

        # An undef value removes the key: a `replace` without
        # authorization_details must not keep the old ones.
        $grant->update( {
                scope                 => join( ' ', sort keys %merged_scope ),
                authorization_details => _rarToSession($new_rar),
                last_used_at          => time,
        } );
    }

    $ctx->{grant_id}     = $grant_id;
    $ctx->{materialized} = 1;
    $code_payload->{ &DATA_KEY } = $ctx;
    return PE_OK;
}

# ---------------------------------------------------------------------------
# Hooks on /oauth2/token

# Hook: oidcGotTokenRequest
# Single gate for everything that turns a code or a token into another token:
# code, refresh token and token exchange (internal, Native SSO, ID-JAG...),
# which all go through this hook first. Refuse what was issued under a grant
# that no longer exists, else restore the grant context into $req->data so
# that the hooks below attach it to the new tokens.
sub restoreOnTokenEndpoint {
    my ( $self, $req, $rp, $grant_type ) = @_;

    if ( $grant_type eq 'authorization_code' ) {
        my $code = $req->param('code') or return PE_OK;
        my $cs = $self->oidc->getAuthorizationCode($code) or return PE_OK;
        return $self->_restoreFromSession( $req, $cs );
    }
    elsif ( $grant_type eq 'refresh_token' ) {
        my $rt = $req->param('refresh_token') or return PE_OK;
        my $rs = $self->oidc->getRefreshToken($rt) or return PE_OK;
        return $self->_restoreFromSession( $req, $rs );
    }
    elsif ( $grant_type eq &TOKEN_EXCHANGE_GRANT ) {
        my $refused = $self->_refuseRepeated( $req, $rp, $grant_type );
        return $refused if $refused;

        # actor_token is the device_secret of Native SSO. The declared token
        # types are not trusted here: the plugin that handles the exchange
        # checks them.
        for my $param (qw(subject_token actor_token)) {
            my $token = $req->param($param) or next;
            my $res;
            if ( my $session = $self->_tokenSession($token) ) {
                $res = $self->_restoreFromSession( $req, $session );
            }
            else {

                # An ID token has no session. Its claim is not verified yet:
                # it may only cause a refusal, never give a grant. The grants
                # of another issuer are not ours.
                my $jwt    = $self->oidc->decryptJwt($token);
                my $claims = $jwt ? getJWTPayload($jwt) : undef;
                $res = $self->_checkGrant( $req, $claims )
                  if ref $claims eq 'HASH'
                  and ( $claims->{iss} // '' ) eq $self->oidc->get_issuer($req);
            }
            return $res if $res;
        }
    }
    return PE_OK;
}

# RFC 6749 section 3.2: parameters must not be repeated, except "resource" and
# "audience" (RFC 8707, RFC 8693)
sub _refuseRepeated {
    my ( $self, $req, $rp, $grant_type ) = @_;
    return PE_OK unless $grant_type eq &TOKEN_EXCHANGE_GRANT;
    my %seen;
    return PE_OK
      unless grep { !/^(?:resource|audience)$/ and $seen{$_}++ }
      $req->parameters->keys;

    $self->userLogger->error(
        "Token exchange with repeated parameters refused for RP $rp");
    $req->response(
        $self->oidc->sendOIDCError( $req, 'invalid_request', 400 ) );
    return PE_SENDRESPONSE;
}

# Refuse the request when the grant of this code or token session is gone,
# else make its context available to the hooks that build the new tokens.
sub _restoreFromSession {
    my ( $self, $req, $session ) = @_;
    my $data     = $self->_withGrant( $session->data );
    my $grant_id = _grantIdOf($data) or return PE_OK;

    # The token is refused but not removed: the grant may only be unreadable
    # for now. It stays refused if the grant is gone.
    my $res = $self->_checkGrant( $req, $data );
    return $res if $res;

    # What is stored on a session was materialized by
    # materializeGrantAndStoreOnCode. The flag is absent from grants created
    # before it existed: set it so their grant_id keeps flowing after an
    # upgrade.
    $req->data->{ &DATA_KEY } ||= {
        %{ $data->{ &DATA_KEY } || {} },
        grant_id     => $grant_id,
        materialized => 1,
    };
    return PE_OK;
}

# Data that names the grant of a token session. An access token of an offline
# session may only be linked to its grant by the refresh token.
sub _withGrant {
    my ( $self, $data ) = @_;
    if ( !_grantIdOf($data) and my $rt = $data->{offline_session_id} ) {
        my $rs = $self->_tokenSession($rt);
        return $rs->data if $rs;
    }
    return $data;
}

# A token whose grant was revoked must behave like an unknown one, i.e.
# invalid_grant (RFC 6749 section 5.2), not a generic error, since clients key
# their re-auth logic on the error code (GHSA-4q83).
sub _checkGrant {
    my ( $self, $req, $data ) = @_;
    return PE_OK unless $self->isRevoked($data);
    $self->logger->warn( "OIDCGrantManagement: refusing a token bound to "
          . "revoked grant `"
          . _forLog( _grantIdOf($data) )
          . "`" );
    $req->response( $self->oidc->sendOIDCError( $req, 'invalid_grant', 400 ) );
    return PE_SENDRESPONSE;
}

# True if this token data (session or JWT claims) names a grant that was
# revoked (DELETE) or no longer exists. Data that names no grant has none to
# revoke. Also called by oidc-id-jag.
sub isRevoked {
    my ( $self, $data ) = @_;
    my $grant_id = _grantIdOf($data) or return 0;
    return $self->_loadGrant($grant_id) ? 0 : 1;
}

# Codes and refresh tokens hold the grant context, access tokens and JWTs only
# the grant_id.
sub _grantIdOf {
    my ($data) = @_;
    my $ctx = $data->{ &DATA_KEY };
    my $id  = ref($ctx) eq 'HASH' ? $ctx->{grant_id} : $data->{grant_id};
    return ref $id ? undef : $id;
}

# Session of any token of this server, whatever its type. Not through the
# getters of the core: they log the identifiers they do not find, and the
# token may come from another server (Matrix token exchange).
sub _tokenSession {
    my ( $self, $token ) = @_;
    my $id = getAccessTokenSessionId($token);

    # Client input: the core dies when hashing wide characters
    return undef if !$id or ref $id or $id =~ /[^\x21-\x7e]/;

    my $session = Lemonldap::NG::Common::Session->new( {
            $self->oidc->_storeOpts,
            hashStore => $self->conf->{hashedSessionStore},
            id        => $id,
            kind      => $self->oidc->sessionKind,
        }
    );
    return $session->error ? undef : $session;
}

# Hook: oidcGenerateRefreshToken
# Carry the grant context onto refresh sessions so it survives rotation.
sub storeOnRefresh {
    my ( $self, $req, $refresh_info, $rp, $offline ) = @_;
    my $ctx = $req->data->{ &DATA_KEY } or return PE_OK;
    $refresh_info->{ &DATA_KEY } = $ctx;
    return PE_OK;
}

# Hooks: oidcGotOnlineRefresh, oidcGotOfflineRefresh
# Before 2.24, the token exchange of the core creates its refresh token without
# calling oidcGenerateRefreshToken, then uses it as a refresh grant: attach the
# grant here, before any token is issued from it.
sub bindRefreshSession {
    my ( $self, $req, $rp, $refresh_info ) = @_;
    my $ctx = $req->data->{ &DATA_KEY } or return PE_OK;
    return PE_OK
      if ( _grantIdOf($refresh_info) // '' ) eq ( $ctx->{grant_id} // '' );

    unless (
        $self->_updateToken(
            $refresh_info->{_session_id},
            { DATA_KEY() => $ctx }
        )
      )
    {
        $self->logger->error( "OIDCGrantManagement: could not attach grant "
              . "`$ctx->{grant_id}` to a refresh token" );
        return PE_ERROR;
    }
    $refresh_info->{ &DATA_KEY } = $ctx;
    return PE_OK;
}

# Hook: oidcGenerateTokenResponse
# The grant has already been materialized at /authorize time
# (materializeGrantAndStoreOnCode): echo grant_id back to the client in the
# JSON token response, and attach the grant to the tokens that have no hook of
# their own.
sub echoGrantId {
    my ( $self, $req, $rp, $tokensResponse, $oidcSession, $userSession,
        $grant_type )
      = @_;
    my $ctx = $req->data->{ &DATA_KEY } || $oidcSession->{ &DATA_KEY }
      or return PE_OK;
    my $grant_id = $ctx->{grant_id} or return PE_OK;
    $tokensResponse->{grant_id} = $grant_id;

    # Before 2.24, the core has no hook on opaque access tokens
    $self->_updateToken( $tokensResponse->{access_token},
        { grant_id => $grant_id } )
      unless $req->data->{_grant_at_tagged};

    # Native SSO copies its device_secret session into the refresh tokens it
    # issues: the grant follows
    $self->_updateToken( $tokensResponse->{device_secret},
        { DATA_KEY() => $ctx } )
      if $tokensResponse->{device_secret};
    return PE_OK;
}

# Hook: oidcGenerateAccessTokenSession (LLNG >= 2.24)
# Record the grant on the access token session, opaque tokens included.
sub addGrantIdToAccessTokenSession {
    my ( $self, $req, $at_info, $rp ) = @_;
    my $ctx = $req->data->{ &DATA_KEY } or return PE_OK;
    if ( $ctx->{grant_id} and $ctx->{materialized} ) {
        $at_info->{grant_id} = $ctx->{grant_id};
        $req->data->{_grant_at_tagged} = 1;
    }
    return PE_OK;
}

# Hook: oidcGenerateIDToken
# An ID token has no session and may be exchanged too (ID-JAG): only a claim
# can tell which grant it belongs to.
sub addGrantIdToIdToken {
    my ( $self, $req, $payload, $rp ) = @_;
    my $ctx = $req->data->{ &DATA_KEY } or return PE_OK;
    $payload->{grant_id} = $ctx->{grant_id}
      if $ctx->{grant_id} and $ctx->{materialized};
    return PE_OK;
}

# Hook: oidcGenerateAccessToken
# Add the `grant_id` claim to the JWT access token. Also patches the AT
# session post-creation (via updateToken) so introspection can surface it.
sub addGrantIdToAccessToken {
    my ( $self, $req, $payload, $rp, $extra_headers ) = @_;
    my $ctx = $req->data->{ &DATA_KEY } or return PE_OK;
    my $grant_id = $ctx->{grant_id} or return PE_OK;

    # Fail closed: only a grant materialized for this authorization, or
    # restored from a code or refresh session, may be attached to a token.
    # On implicit and hybrid flows the action is not processed, and a
    # grant_id taken from the request may belong to another user, so drop
    # the claim. Returning PE_ERROR would not be enough: the implicit branch
    # of the core still issues the ID token when the access token fails.
    unless ( $ctx->{materialized} ) {
        $self->logger->error(
            "OIDCGrantManagement: not adding grant `"
              . _forLog($grant_id)
              . "` to the access "
              . "token: the grant was not materialized for this request" );
        return PE_OK;
    }

    $payload->{grant_id} = $grant_id;
    if ( my $jti = $payload->{jti} ) {
        $self->_updateToken( $jti, { grant_id => $grant_id } );
        $req->data->{_grant_at_tagged} = 1;
    }
    return PE_OK;
}

# Hook: oidcGenerateIntrospectionResponse
sub addGrantIdToIntrospection {
    my ( $self, $req, $response, $rp, $token_data ) = @_;
    my $data = $self->_withGrant($token_data);
    if ( $self->isRevoked($data) ) {
        %$response = ( active => JSON::false );

        # Not an error: stops the hooks that would complete the response
        return PE_SENDRESPONSE;
    }
    if ( my $grant_id = _grantIdOf($data) ) {
        $response->{grant_id} = $grant_id;
    }
    return PE_OK;
}

# Hook: oidcGenerateMetadata
# Advertise grant_management_endpoint and grant_management_actions_supported
# in /.well-known/openid-configuration.
sub advertiseEndpoint {
    my ( $self, $req, $metadata ) = @_;
    my $issuer = $metadata->{issuer};
    my $uri    = $self->conf->{oidcServiceMetaDataGrantManagementURI}
      || 'grants';
    my $sep = $issuer =~ m{/$} ? '' : '/';
    $metadata->{grant_management_endpoint} =
      $issuer . $sep . $self->oidc->path . '/' . $uri;
    $metadata->{grant_management_actions_supported} =
      [ @{ &SUPPORTED_ACTIONS } ];
    return PE_OK;
}

# ---------------------------------------------------------------------------
# RESTful endpoint /oauth2/grants/{grant_id}

sub handleGrantEndpoint {
    my ( $self, $req ) = @_;

    my $grant_id = $req->param('grant_id')
      or return $self->_jsonError( $req, 400, 'invalid_request',
        'grant_id is required' );

    my ( $rp, $auth_method ) =
      $self->oidc->checkEndPointAuthenticationCredentials($req);
    return $self->oidc->invalidClientResponse($req) unless $rp;

    # The grant endpoint serves only a caller that proved it is the client.
    # A bare client_id (`none`) proves nothing: the token endpoint accepts it
    # because PKCE protects the code there, which is not the case here.
    if ( !$auth_method or $auth_method eq 'none' ) {
        $self->logger->error(
            "OIDCGrantManagement: grant endpoint called without client "
              . "authentication" );
        return $self->oidc->invalidClientResponse($req);
    }

    # The core does not check a public client's certificate at all, and
    # before 2.23.4 it did not check its secret either: check both here so
    # the endpoint does not depend on the core version. The JWS methods are
    # verified by the core whatever the client type.
    if ( $self->oidc->rpOptions->{$rp}->{oidcRPMetaDataOptionsPublic} ) {
        if ( $auth_method eq 'tls_client_auth' ) {
            $self->logger->error(
                "OIDCGrantManagement: public client `$rp` cannot authenticate "
                  . "with a client certificate on the grant endpoint" );
            return $self->oidc->invalidClientResponse($req);
        }
        if ( $auth_method =~ /^client_secret_(?:basic|post)$/ ) {
            my ( undef, $given ) =
              $self->oidc->getEndPointAuthenticationCredentials($req);
            my $registered = $self->oidc->rpOptions->{$rp}
              ->{oidcRPMetaDataOptionsClientSecret} // '';
            unless ( length $registered
                and defined $given
                and length $given
                and $given eq $registered )
            {
                $self->logger->error(
                    "OIDCGrantManagement: wrong client secret for public "
                      . "client `$rp` on the grant endpoint" );
                return $self->oidc->invalidClientResponse($req);
            }
        }
    }

    my $client_id =
      $self->oidc->rpOptions->{$rp}->{oidcRPMetaDataOptionsClientID};

    my $grant = $self->_loadGrant($grant_id);
    return $self->_jsonError( $req, 404, 'invalid_grant',
        'No such grant_id' )
      unless $grant;

    if ( ( $grant->data->{client_id} || '' ) ne $client_id ) {
        $self->logger->error( "OIDCGrantManagement: client `$client_id` "
              . "tried to access grant `$grant_id` owned by "
              . ( $grant->data->{client_id} // '<undef>' ) );
        return $self->_jsonError( $req, 403, 'invalid_grant',
            'Grant does not belong to this client' );
    }

    my $method = uc( $req->env->{REQUEST_METHOD} || 'GET' );
    if ( $method eq 'GET' ) {
        return $self->_grantGet( $req, $grant );
    }
    elsif ( $method eq 'DELETE' ) {
        return $self->_grantDelete( $req, $grant, $rp );
    }
    return $self->_jsonError( $req, 405, 'invalid_request',
        "Method $method not allowed" );
}

sub _grantGet {
    my ( $self, $req, $grant ) = @_;
    my $details = _rarFromSession( $grant->data );
    my $body    = {
        scopes => [
            map { { scope => $_ } } split /\s+/, $grant->data->{scope} || ''
        ],
        (
            $details
            ? ( authorization_details => $details )
            : ()
        ),
    };
    return $self->p->sendJSONresponse( $req, $body, code => 200 );
}

sub _grantDelete {
    my ( $self, $req, $grant, $rp ) = @_;
    my $grant_id = $grant->id;
    if ( $grant->remove ) {
        $self->logger->debug(
            "OIDCGrantManagement: revoked grant `$grant_id` for $rp");
    }
    else {
        $self->logger->error(
            "OIDCGrantManagement: failed to remove grant `$grant_id`: "
              . $grant->error );
        return $self->_jsonError( $req, 500, 'server_error',
            'Failed to remove grant' );
    }

    # Spec mandates 204 No Content on success.
    return $self->p->sendBinaryResponse( $req, '', code => 204 );
}

# ---------------------------------------------------------------------------
# Helpers

# Never read from the local cache: another node may have revoked the grant.
sub _loadGrant {
    my ( $self, $grant_id ) = @_;

    # May come from a JWT claim: the core dies when hashing wide characters
    return undef if !$grant_id or $grant_id =~ /[^\x21-\x7e]/;
    return $self->oidc->getOpenIDConnectSession( $grant_id, &SESSION_KIND,
        noCache => 1 );
}

# A value received from outside must not be able to start a new log line
sub _forLog {
    my $value = substr( $_[0] // '', 0, 128 );
    $value =~ s/[^\x20-\x7e]/?/g;
    return $value;
}

# updateToken() was renamed in LLNG 3.0
sub _updateToken {
    my ( $self, $id, $infos ) = @_;
    return undef unless $id;
    my $update =
      $self->oidc->can('updateState') || $self->oidc->can('updateToken');
    return $self->oidc->$update( $id, $infos );
}

# Same form as in oidc-rar: a list, or ASCII JSON when it holds non-ASCII
# characters, which some session backends (File) do not give back as they were
sub _rarToSession {
    my ($details) = @_;
    return $details
      unless $details
      and JSON->new->encode($details) =~ /[^\x00-\x7f]/;
    return JSON->new->ascii->canonical->encode($details);
}

sub _rarFromSession {
    my ($data) = @_;
    my $details = $data->{authorization_details};
    $details = eval { JSON->new->decode($details) }
      if $details and !ref $details;
    return $details;
}

# Union of two `authorization_details` arrays, deduped by structural
# equality (cheap JSON-canonical comparison). Used by the `update`
# action so a fintech adding a second account doesn't lose the first one.
sub _mergeRar {
    my ( $existing, $new ) = @_;
    return $existing unless defined $new and ref($new) eq 'ARRAY';
    return $new
      unless defined $existing
      and ref($existing) eq 'ARRAY'
      and @$existing;

    my %seen;
    my @out;
    for my $entry ( @$existing, @$new ) {
        my $key = JSON->new->canonical->encode($entry);
        next if $seen{$key}++;
        push @out, $entry;
    }
    return \@out;
}

sub _jsonError {
    my ( $self, $req, $code, $error, $description ) = @_;
    return $self->p->sendJSONresponse(
        $req,
        {
            error => $error,
            ( $description ? ( error_description => $description ) : () ),
        },
        code => $code,
    );
}

1;
