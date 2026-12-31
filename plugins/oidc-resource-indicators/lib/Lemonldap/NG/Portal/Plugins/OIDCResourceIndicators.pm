package Lemonldap::NG::Portal::Plugins::OIDCResourceIndicators;

# RFC 8707: Resource Indicators for OAuth 2.0
#
# Provider-side implementation. Lets clients name target Resource Server(s)
# on /authorize and /token via the `resource` parameter, evaluates per-RS
# scope rules, and binds issued tokens (JWT `aud`, introspection, refresh)
# to the resolved RS identifiers.

use strict;
use Mouse;
use JSON qw(decode_json encode_json);
use Lemonldap::NG::Portal::Main::Constants qw(PE_OK PE_SENDRESPONSE);
use Lemonldap::NG::Common::JWT qw(getAccessTokenSessionId);

our $VERSION = '2.23.0';

extends 'Lemonldap::NG::Portal::Lib::OIDCPlugin';

# All hooks listed here exist in LLNG >= 2.23. The draft for #3542 used a
# new core hook `oidcGenerateAccessTokenSession`; here we substitute it
# with a post-hoc patch via `oidcGenerateTokenResponse` + `updateToken`,
# which keeps the plugin pure-userland (no core change required).
use constant hook => {
    oidcGotRequest                    => 'captureResourceParam',
    oidcGotTokenRequest               => 'handleTokenRequest',
    oidcGotClientCredentialsGrant     => 'handleClientCredentials',
    oidcGotOnlineRefresh              => 'handleRefreshRSScopes',
    oidcGotOfflineRefresh             => 'handleRefreshRSScopes',
    oidcResolveScope                  => 'evaluateRSScopes',
    oidcGenerateCode                  => 'storeRSInCode',
    oidcGenerateRefreshToken          => 'storeRSInRefreshToken',
    oidcGenerateTokenResponse         => 'storeRSInAccessTokenSession',
    oidcGenerateIntrospectionResponse => 'addRSToIntrospection',
    oidcGenerateAccessToken           => 'addAudienceToToken',
};

has _ruleSubs => (
    is      => 'rw',
    isa     => 'HashRef',
    default => sub { {} },
);

# Per-RP JSON-decoded views of the scalar Options leaves:
#   _rsScopes->{$rp}  = { scope => description }
#   _rsRules->{$rp}   = { scope => perl_rule }
# Both populated at init from oidcRPMetaDataOptionsRIScopes /
# oidcRPMetaDataOptionsRIScopeRules. RPs with invalid JSON are absent
# from these hashes (no RS scopes / no rules → secure default).
has _rsScopes => (
    is      => 'rw',
    isa     => 'HashRef',
    default => sub { {} },
);

has _rsRules => (
    is      => 'rw',
    isa     => 'HashRef',
    default => sub { {} },
);

# INITIALIZATION - decode scalar JSON leaves + pre-compile RS scope rules
sub init {
    my ($self) = @_;

    my $opts = $self->conf->{oidcRPMetaDataOptions} || {};
    for my $rp ( keys %$opts ) {

        # RS scope descriptions
        if ( my $raw = $opts->{$rp}->{oidcRPMetaDataOptionsRIScopes} ) {
            my $decoded = eval { decode_json($raw) };
            if ( $@ or ref($decoded) ne 'HASH' ) {
                my $why = $@ || 'not a JSON object';
                $self->logger->error(
                    "OIDCResourceIndicators: invalid JSON in "
                      . "oidcRPMetaDataOptionsRIScopes for RP '$rp': $why "
                      . "— ignoring (no RS scopes for this RP)" );
            }
            else {
                $self->_rsScopes->{$rp} = $decoded;
            }
        }

        # RS scope rules
        my $rules;
        if ( my $raw = $opts->{$rp}->{oidcRPMetaDataOptionsRIScopeRules} ) {
            $rules = eval { decode_json($raw) };
            if ( $@ or ref($rules) ne 'HASH' ) {
                my $why = $@ || 'not a JSON object';
                $self->logger->error(
                    "OIDCResourceIndicators: invalid JSON in "
                      . "oidcRPMetaDataOptionsRIScopeRules for RP '$rp': $why "
                      . "— ignoring (no rules for this RP)" );
                next;
            }
            $self->_rsRules->{$rp} = $rules;
        }
        $rules ||= {};

        # Pre-compile Perl rules (skip the trivial 1 / 0 / accept / deny ones).
        for my $scope ( keys %$rules ) {
            my $rule = $rules->{$scope};
            next unless defined $rule and length $rule;
            next if $rule eq '1' || $rule eq '0';
            next if lc($rule) eq 'accept' || lc($rule) eq 'deny';

            my $hd         = $self->p->HANDLER;
            my $expression = $hd->substitute($rule);
            my $sub        = $hd->buildSub($expression);

            unless ($sub) {
                my $error = $hd->tsv->{jail}->error || 'Unknown error';
                $self->logger->error(
                    "OIDCResourceIndicators: Invalid rule for RS '$rp' "
                      . "scope '$scope': $rule - $error" );
                return 0;
            }

            $self->_ruleSubs->{$rule} = $sub;
            $self->logger->debug(
                "OIDCResourceIndicators: Pre-compiled rule for RS '$rp' "
                  . "scope '$scope'"
            );
        }
    }

    return $self->SUPER::init;
}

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

# Hook: Capture the 'resource' parameter on /authorize (RFC 8707)
sub captureResourceParam {
    my ( $self, $req, $oidc_request ) = @_;

    # RFC 8707: resource parameter can appear multiple times.
    my @resources;
    if ( my $params = $self->_protectedParameters( $req, $oidc_request ) ) {
        my $res = $params->{resource};
        @resources = grep { defined and !ref }
          ( ref $res eq 'ARRAY' ? @$res : ($res) );
    }
    else {

        # Plack::Request::param returns all values in list context.
        @resources = $req->param('resource');

        # Also check if it was set in the oidc_request hash
        if ( my $res = $oidc_request->{resource} ) {
            push @resources, ( ref($res) eq 'ARRAY' ? @$res : ($res) );
        }

        # The core does not know this parameter: its consent form loses it
        # when the request is not in the URL any more (after a login).
        if (@resources) {
            $self->p->setHiddenFormValue( $req, 'resource',
                encode_json( \@resources ) );
        }
        elsif ( my $kept = $self->p->getHiddenFormValue( $req, 'resource' ) ) {
            my $list = eval { decode_json($kept) };
            @resources = grep { defined and !ref } @$list
              if ref $list eq 'ARRAY';
        }
    }

    # An earlier call may have stored the value of the URL
    delete $req->data->{rs_audiences};

    if (@resources) {

        # Remove duplicates
        my %seen;
        @resources = grep { !$seen{$_}++ } @resources;

        $req->data->{rs_audiences} = \@resources;
        $self->logger->debug(
            "OIDCResourceIndicators: Captured resource param: "
              . $self->_logExcerpt( join( ', ', @resources ) ) );
    }

    return PE_OK;
}

# Hook: Handle token request - restores RS audiences from code session for
# authorization_code and keeps a refresh within the grant
sub handleTokenRequest {
    my ( $self, $req, $rp, $grant_type ) = @_;

    # For authorization_code: restore rs_audiences from code session
    if ( $grant_type eq 'authorization_code' ) {
        my $code = $req->param('code');
        if ($code) {

            # Read the code session to get stored rs_audiences
            # (code session is not yet consumed at this point)
            my $codeSession = $self->oidc->getAuthorizationCode($code);
            if ( $codeSession && $codeSession->data->{rs_audiences} ) {
                $req->data->{rs_resolved_audiences} =
                  $codeSession->data->{rs_audiences};
                $self->logger->debug(
                    "OIDCResourceIndicators: Restored RS audiences from code: "
                      . $self->_logExcerpt(
                        join( ', ', @{ $codeSession->data->{rs_audiences} } )
                      )
                );
            }
        }
    }

    # For refresh_token: the resource must stay within the grant. This runs
    # before the core rotates the refresh token, so a refused request does
    # not consume it. handleRefreshRSScopes keeps the same check as defence.
    elsif ( $grant_type eq 'refresh_token' ) {
        my @resources = $req->param('resource');
        my $rt        = $req->param('refresh_token');
        if ( @resources and $rt ) {
            my $session = $self->oidc->getRefreshToken($rt);
            my $client_id = $self->oidc->rpOptions->{$rp}
              ->{oidcRPMetaDataOptionsClientID};

            # Unknown token or one belonging to another client: leave the
            # answer to the core (invalid_grant).
            if (    $session
                and ( $session->data->{client_id} // '' ) eq $client_id )
            {
                my @outside =
                  $self->_resourcesOutsideGrant( $session->data, @resources );
                return $self->_refuseOutsideGrant( $req, @outside )
                  if @outside;
            }
        }
    }

    return PE_OK;
}

# Hook: client_credentials grant. The core plugin answers the grant from its
# own oidcGotTokenRequest hook, which runs before ours, so the resource is
# read here. $infos is the session built for the client: the RS access rules
# see the same variables as the client's own rule in core.
sub handleClientCredentials {
    my ( $self, $req, $infos, $rp ) = @_;

    my @resources = $req->param('resource');
    if (@resources) {
        my %seen;
        @resources = grep { !$seen{$_}++ } @resources;
        $req->data->{rs_audiences} = \@resources;
        $self->logger->debug( "OIDCResourceIndicators: Captured resource param "
              . "for client_credentials: "
              . $self->_logExcerpt( join( ', ', @resources ) ) );
    }
    $req->data->{rs_grant_type} = 'clientcredentials';

    # Evaluate the RS scope rules even without a `resource`: the token still
    # carries the client's own audience, so an RS reachable through it must be
    # gated (GHSA-f9fr). The client session is passed explicitly so the rules
    # see the same variables as the client's own rule in core.
    my @scope_values = split( /\s+/, $infos->{_scope} // '' );
    $self->evaluateRSScopes( $req, \@scope_values, $rp, $infos );
    $infos->{_scope} = join( ' ', @scope_values );

    return PE_OK;
}

# Return the resources that are not part of the grant stored in a refresh
# session. A missing or malformed rs_audiences is an empty grant.
sub _resourcesOutsideGrant {
    my ( $self, $session_data, @resources ) = @_;
    my $stored = $session_data->{rs_audiences};
    my %allowed =
      ref($stored) eq 'ARRAY' ? map { $_ => 1 } @$stored : ();
    return grep { !$allowed{$_} } @resources;
}

sub _refuseOutsideGrant {
    my ( $self, $req, @outside ) = @_;
    $self->userLogger->error(
        "OIDCResourceIndicators: refresh requested resource(s) outside "
          . "the grant: " . $self->_logExcerpt( join( ', ', @outside ) ) );
    $req->response(
        $self->oidc->sendOIDCError(
            $req, 'invalid_target', 400,
            'resource is not covered by the original authorization'
        )
    );
    return PE_SENDRESPONSE;
}

# Hook: Handle RS scopes during refresh token grant
# Called via oidcGotOnlineRefresh or oidcGotOfflineRefresh
sub handleRefreshRSScopes {
    my ( $self, $req, $rp, $session_data, $userData ) = @_;

    # RFC 8707: resource parameter can appear on token endpoint, possibly
    # multi-valued. Plack::Request::param returns all values in list context.
    my @resources = $req->param('resource');
    if (@resources) {
        my %seen;
        @resources = grep { !$seen{$_}++ } @resources;

        # RFC 8707 section 2: a resource sent on a refresh may only narrow
        # the audiences of the original authorization. A value outside the
        # grant is refused, even when it names a known resource server. The
        # same check runs earlier, in handleTokenRequest.
        my @outside =
          $self->_resourcesOutsideGrant( $session_data, @resources );
        return $self->_refuseOutsideGrant( $req, @outside ) if @outside;

        $req->data->{rs_audiences} = \@resources;
        $self->logger->debug(
            "OIDCResourceIndicators: Captured resource param for refresh: "
              . $self->_logExcerpt( join( ', ', @resources ) ) );
    }

    # Only continue if a resource was sent or the grant stores audiences
    my $stored_aud = $session_data->{rs_audiences};
    return PE_OK
      unless @resources
      or ( ref($stored_aud) eq 'ARRAY' and @$stored_aud );

    # The RS access rules see the grant type of the original authorization
    $req->data->{rs_grant_type} = $session_data->{grant_type} // '';

    # The RS rules must see the token subject's attributes. On an online
    # refresh the core passes them as $userData but leaves $req->sessionInfo
    # as the empty hash it initialises on every request; on an offline refresh
    # the user data lives in the refresh session. Pass the resolved user info
    # explicitly to the rule evaluation rather than mutating $req->sessionInfo,
    # which the core reuses right after this hook (GHSA-7gwf).
    my $user_info = $userData || $session_data;

    if (@resources) {

        # Get scope from session and evaluate RS scopes
        my $scope = $session_data->{scope} || '';
        my @scope_values = split( /\s+/, $scope );

        # Call the same evaluation logic as oidcResolveScope. This may strip
        # denied RS scopes from @scope_values; persist the filtered list back
        # into the refresh session data so downstream token generation uses
        # only granted scopes.
        $self->evaluateRSScopes( $req, \@scope_values, $rp, $user_info );
        $session_data->{scope} = join( ' ', @scope_values );
    }

    # No new resource param: restore the audiences of the grant, minus those
    # an RS no longer accepts (client removed from its list, rule changed).
    # The refresh session keeps the original list on purpose: it is the
    # grant, and it is filtered again on every refresh, so an RS that
    # accepts the client again gets its audience back.
    else {
        my $vars = $self->_ruleVariables( $req, $user_info );
        my @kept = grep {
            my $rs_rp = $self->_findRPByAudience($_);
            $rs_rp and $self->_rsAuthorized( $req, $rp, $rs_rp, $vars )
        } @$stored_aud;
        if (@kept) {
            $req->data->{rs_resolved_audiences} = \@kept;
            $self->logger->debug(
                "OIDCResourceIndicators: Restored RS audiences from refresh "
                  . "session: "
                  . $self->_logExcerpt( join( ', ', @kept ) ) );
        }
    }

    return PE_OK;
}

# Hook: Store RS data in authorization code session
sub storeRSInCode {
    my ( $self, $req, $oidc_request, $rp, $code_payload ) = @_;

    if ( my $audiences = $req->data->{rs_resolved_audiences} ) {
        $code_payload->{rs_audiences} = $audiences;
        $self->logger->debug(
            "OIDCResourceIndicators: Stored RS audiences in code session: "
              . $self->_logExcerpt( join( ', ', @$audiences ) ) );
    }

    return PE_OK;
}

# Hook: Store RS data in refresh token session
sub storeRSInRefreshToken {
    my ( $self, $req, $refresh_info, $rp, $offline ) = @_;

    if ( my $audiences = $req->data->{rs_resolved_audiences} ) {
        $refresh_info->{rs_audiences} = $audiences;
        $self->logger->debug(
            "OIDCResourceIndicators: Stored RS audiences in refresh token: "
              . $self->_logExcerpt( join( ', ', @$audiences ) ) );
    }

    return PE_OK;
}

# Hook: Patch the access token session post-creation, so introspection can
# return the RS audiences. Without `oidcGenerateAccessTokenSession` (which
# the draft for #3542 added in core), we resolve the AT session id from the
# emitted token: getAccessTokenSessionId() handles both JWT (jti) and opaque
# (token == session id) cases.
sub storeRSInAccessTokenSession {
    my ( $self, $req, $rp, $tokensResponse, $oidcSession, $userSession,
        $grant_type )
      = @_;

    my $rs_aud = $req->data->{rs_resolved_audiences};
    return PE_OK unless $rs_aud and @$rs_aud;

    my $token = $tokensResponse->{access_token} or return PE_OK;
    my $at_id = getAccessTokenSessionId($token) or return PE_OK;

    my $update =
      $self->oidc->can('updateState') || $self->oidc->can('updateToken');
    $self->oidc->$update( $at_id, { rs_audiences => $rs_aud } );
    $self->logger->debug(
        "OIDCResourceIndicators: Patched AT session $at_id with RS audiences: "
          . $self->_logExcerpt( join( ', ', @$rs_aud ) ) );
    return PE_OK;
}

# Hook: Add RS audiences to introspection response
sub addRSToIntrospection {
    my ( $self, $req, $response, $rp, $token_data ) = @_;

    if ( my $rs_aud = $token_data->{rs_audiences} ) {

        # Merge RS audiences into the aud claim
        my $aud = $response->{aud};
        if ($aud) {
            my @all_aud = ref($aud) eq 'ARRAY' ? @$aud : ($aud);
            my %seen = map { $_ => 1 } @all_aud;
            push @all_aud, grep { !$seen{$_}++ } @$rs_aud;
            $response->{aud} = \@all_aud;
        }
        else {
            $response->{aud} = $rs_aud;
        }
        $self->logger->debug(
            "OIDCResourceIndicators: Added RS audiences to introspection: "
              . $self->_logExcerpt( join( ', ', @$rs_aud ) ) );
    }

    return PE_OK;
}

# Hook: Evaluate RS scope authorization rules
sub evaluateRSScopes {
    my ( $self, $req, $scopeList, $rp, $userinfo ) = @_;

    # client_credentials resolves its scope through getScope() — i.e. this
    # oidcResolveScope hook — before the client session exists, and before
    # oidcGotClientCredentialsGrant runs handleClientCredentials, which
    # re-runs this evaluation with the built $infos passed as $userinfo.
    # Gating the RS scopes at the getScope() pass would judge rules that
    # read client attributes ($_clientId, …) against the empty
    # $req->sessionInfo, wrongly deny them and strip the scope; the grant
    # would then fail with invalid_scope before $infos is ever seen. Defer
    # to handleClientCredentials, which supplies $userinfo. This only
    # applies to the token endpoint itself.
    my $path = $self->oidc->can('path') && $self->oidc->path || 'oauth2';
    my $tokenUri = $self->conf->{oidcServiceMetaDataTokenURI} || 'token';
    if (   !$userinfo
        and ( $req->param('grant_type') // '' ) eq 'client_credentials'
        and !$req->data->{_oidc_request}
        and $req->path_info =~ m{\A/+\Q$path\E/+\Q$tokenUri\E/*\z} )
    {
        return PE_OK;
    }

    # RSes to gate for this request: those named in `resource` (captured into
    # rs_audiences) plus every RI-enabled RS whose identifier the token will
    # carry anyway through the client's own audience list (client_id +
    # AdditionalAudiences). Leaving out `resource` must not skip the RS rules,
    # since that audience is present regardless (GHSA-f9fr).
    my %aud_set = map { $_ => 1 } @{ $req->data->{rs_audiences} // [] };
    if ( $self->oidc->can('getAudiences') ) {
        for my $a ( @{ $self->oidc->getAudiences($rp) || [] } ) {
            $aud_set{$a} = 1 if defined $a and $self->_findRPByAudience($a);
        }
    }
    my $audiences = [ keys %aud_set ];
    return PE_OK unless @$audiences;

    my @resolved_audiences;
    my $vars = $self->_ruleVariables( $req, $userinfo );

    # Track scope decisions per RS
    my %rs_scope_decisions;    # scope => 1 (granted) or 0 (denied)

    # Requested scopes of refused resource servers
    my %refused_scopes;

    for my $aud (@$audiences) {

        # Find the RP corresponding to this audience
        my $rs_rp = $self->_findRPByAudience($aud);
        unless ($rs_rp) {
            $self->logger->debug(
                "OIDCResourceIndicators: No RS found for audience '"
                  . $self->_logExcerpt($aud)
                  . "', ignoring" );
            next;
        }

        # The RS must accept this client and the subject of the token. A
        # refused RS is dropped like an unknown one: the token is issued
        # without that audience, so the RS rejects it. Its own scopes are
        # stripped too, unless an authorized RS grants them (see below).
        unless ( $self->_rsAuthorized( $req, $rp, $rs_rp, $vars ) ) {
            my $rs_scopes = $self->_rsScopes->{$rs_rp} // {};
            $refused_scopes{$_} = 1
              for grep { exists $rs_scopes->{$_} } @$scopeList;
            next;
        }

        push @resolved_audiences, $aud;

        # Get RS scopes and rules from the init-time decoded views
        my $rs_scopes = $self->_rsScopes->{$rs_rp} // {};
        my $rs_rules  = $self->_rsRules->{$rs_rp}  // {};

        # Check which requested scopes are RS scopes and evaluate their rules
        for my $scope (@$scopeList) {

            # Only process if this is an RS scope
            next unless exists $rs_scopes->{$scope};

            # Get the rule, default to '1' (always granted)
            my $rule = $rs_rules->{$scope} // '1';

            my $granted = $self->_evaluateRule( $req, $rule, $rs_rp, $vars );

            if ($granted) {
                $self->logger->debug(
                    "OIDCResourceIndicators: Granted scope '$scope' for "
                      . "audience '$aud'" );
                $rs_scope_decisions{$scope} //= 1;
            }
            else {
                $self->logger->debug(
                    "OIDCResourceIndicators: Denied scope '$scope' for "
                      . "audience '$aud'" );

                # ANY denial wins (AND logic for security)
                $rs_scope_decisions{$scope} = 0;
            }
        }
    }

    # A scope of a refused RS is denied, unless an authorized RS decided on
    # it: its decision stands (granted, or already denied by its rule).
    # Done after the loop so that the order of the resources does not matter.
    $rs_scope_decisions{$_} //= 0 for keys %refused_scopes;

    # Now modify the scope list to remove denied RS scopes
    if (%rs_scope_decisions) {
        my @allowed_scopes;
        while (@$scopeList) {
            my $scope = shift(@$scopeList);

            # Keep scope if: not an RS scope, or RS scope that was granted
            if ( !exists $rs_scope_decisions{$scope}
                || $rs_scope_decisions{$scope} )
            {
                push @allowed_scopes, $scope;
            }
            else {
                $self->logger->debug(
                    "OIDCResourceIndicators: Removing denied scope "
                      . "'$scope' from list" );
            }
        }
        push @$scopeList, @allowed_scopes;
    }

    # Store resolved audiences for use in token generation
    $req->data->{rs_resolved_audiences} = \@resolved_audiences
      if @resolved_audiences;

    return PE_OK;
}

# Hook: Add audience to access token JWT payload
sub addAudienceToToken {
    my ( $self, $req, $payload, $rp ) = @_;

    my $audiences = $req->data->{rs_resolved_audiences} // [];
    return PE_OK unless @$audiences;

    # Get current audience from token (should be client_id)
    my $current_aud = $payload->{aud};

    if ($current_aud) {

        # Merge with existing audience
        my @all_aud =
          ref($current_aud) eq 'ARRAY' ? @$current_aud : ($current_aud);
        push @all_aud, @$audiences;

        # Remove duplicates while preserving order
        my %seen;
        @all_aud = grep { !$seen{$_}++ } @all_aud;

        # Set audience (as array if multiple, string if single)
        $payload->{aud} = @all_aud > 1 ? \@all_aud : $all_aud[0];
    }
    else {
        # No existing audience, add RS audiences
        $payload->{aud} = @$audiences > 1 ? $audiences : $audiences->[0];
    }

    $self->logger->debug(
        "OIDCResourceIndicators: Added audiences to token: "
          . $self->_logExcerpt( join( ', ', @$audiences ) ) );

    return PE_OK;
}

# Helper: Find an RP by its RS identifier (audience)
sub _findRPByAudience {
    my ( $self, $audience ) = @_;

    for my $rp ( keys %{ $self->conf->{oidcRPMetaDataOptions} || {} } ) {
        my $opts = $self->conf->{oidcRPMetaDataOptions}->{$rp};
        next unless $opts->{oidcRPMetaDataOptionsEnableRI};

        # RS identifier defaults to clientId
        my $rs_id = $opts->{oidcRPMetaDataOptionsRIIdentifier}
          || $opts->{oidcRPMetaDataOptionsClientID};

        return $rp if defined $rs_id && $rs_id eq $audience;
    }

    return;
}

# Helper: may client $rp get a token bound to resource server $rs_rp?
# The RS lists the clients it accepts in oidcRPMetaDataOptionsRIAuthorizedRP
# (empty = none; a client may always target itself), and its access rule
# must accept $vars, as for a token issued to the RS itself.
sub _rsAuthorized {
    my ( $self, $req, $rp, $rs_rp, $vars ) = @_;

    if ( $rs_rp ne $rp ) {
        my $list = ( $self->oidc->rpOptions->{$rs_rp} // {} )
          ->{oidcRPMetaDataOptionsRIAuthorizedRP} // '';
        unless ( grep { $_ eq $rp } split /[,;\s]+/, $list ) {
            $self->userLogger->warn( "OIDCResourceIndicators: RP $rp is not "
                  . "authorized to request a token for resource server $rs_rp"
            );
            return 0;
        }
    }

    if ( my $rule = $self->oidc->rpRules->{$rs_rp} ) {
        my $ok = eval { $rule->( $req, $vars ) };
        $self->logger->error(
            "OIDCResourceIndicators: Error evaluating the access rule of "
              . "resource server $rs_rp: $@" )
          if $@;
        unless ($ok) {
            $self->userLogger->warn( "OIDCResourceIndicators: access rule of "
                  . "resource server $rs_rp refused the token for RP $rp" );
            return 0;
        }
    }

    return 1;
}

# Helper: variables for the RS access rules, as core builds them for the
# access rule of the client itself: the session plus _oidc_grant_type
sub _ruleVariables {
    my ( $self, $req, $userinfo ) = @_;
    my $grant_type = $req->data->{rs_grant_type}
      // $req->data->{_oidc_flow} // '';
    return { %{ $userinfo || $req->sessionInfo || {} },
        _oidc_grant_type => $grant_type };
}

# Helper: Evaluate a Perl rule
sub _evaluateRule {
    my ( $self, $req, $rule, $rp, $vars ) = @_;

    # Simple cases
    return 1 if $rule eq '1' || lc($rule) eq 'accept';
    return 0 if $rule eq '0' || lc($rule) eq 'deny';

    # Check cache for compiled sub
    my $sub = $self->_ruleSubs->{$rule};
    unless ($sub) {

        # Build the rule using the portal's handler
        my $hd         = $self->p->HANDLER;
        my $expression = $hd->substitute($rule);
        $sub = $hd->buildSub($expression);

        unless ($sub) {
            $self->logger->error(
                "OIDCResourceIndicators: Invalid rule for RS scope: $rule - "
                  . ( $hd->tsv->{jail}->error || 'Unknown error' ) );
            return 0;
        }

        # Cache the compiled sub
        $self->_ruleSubs->{$rule} = $sub;
    }

    # Evaluate the rule with the resolved user variables (the refresh and
    # client_credentials paths pass them explicitly; on authorize they come
    # from $req->sessionInfo through _ruleVariables)
    my $result = eval { $sub->( $req, $vars // $req->sessionInfo ) };
    if ($@) {
        $self->logger->error(
            "OIDCResourceIndicators: Error evaluating rule '$rule': $@");
        return 0;
    }

    return $result ? 1 : 0;
}

# Text of a request in a log line: short, and on a single line
sub _logExcerpt {
    my ( $self, $text ) = @_;
    $text = substr( $text // '', 0, 200 );
    $text =~ s/[^\x20-\x7E]/?/g;
    return $text;
}

1;
