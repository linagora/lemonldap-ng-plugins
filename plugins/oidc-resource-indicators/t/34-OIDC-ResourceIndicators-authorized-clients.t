use warnings;
use Test::More;
use strict;
use IO::String;
use MIME::Base64;
use JSON;
use URI::Escape ();

BEGIN {
    require 't/test-lib.pm';
    require 't/oidc-lib.pm';
}

# A resource server decides which clients may get a token bound to it
# (oidcRPMetaDataOptionsRIAuthorizedRP, empty = none) and its access rule
# must accept the subject of the token.

my $API     = 'https://api.example.com';
my $M2M     = 'https://m2m.example.com';
my $CLOSED  = 'https://closed.example.com';
my $SELF_RS = 'https://self.example.com';
my $ATTR    = 'https://attr.example.com';
my %FLOW    = map { $_ => "https://$_.example.com" }
  qw(authorizationcode implicit hybrid);

sub client {
    my ( $id, %extra ) = @_;
    return {
        oidcRPMetaDataOptionsDisplayName                 => $id,
        oidcRPMetaDataOptionsClientID                    => $id,
        oidcRPMetaDataOptionsClientSecret                => $id,
        oidcRPMetaDataOptionsAccessTokenJWT              => 1,
        oidcRPMetaDataOptionsBypassConsent               => 1,
        oidcRPMetaDataOptionsRedirectUris                => "http://$id.com/",
        oidcRPMetaDataOptionsIDTokenSignAlg              => 'HS512',
        oidcRPMetaDataOptionsAllowOffline                => 1,
        oidcRPMetaDataOptionsRefreshToken                => 1,
        oidcRPMetaDataOptionsAllowClientCredentialsGrant => 1,
        %extra,
    };
}

sub rs {
    my ( $id, $identifier, %extra ) = @_;
    return client(
        $id,
        oidcRPMetaDataOptionsEnableRI     => 1,
        oidcRPMetaDataOptionsRIIdentifier => $identifier,
        %extra,
    );
}

my $op = LLNG::Manager::Test->new( {
        ini => {
            domain                          => 'idp.com',
            portal                          => 'http://auth.op.com/',
            authentication                  => 'Demo',
            userDB                          => 'Same',
            issuerDBOpenIDConnectActivation => 1,
            customPlugins => '::Plugins::OIDCResourceIndicators',
            oidcServiceAllowOffline      => 1,
            oidcServiceAllowImplicitFlow => 1,
            oidcServiceAllowHybridFlow   => 1,
            oidcRPMetaDataExportedVars   => {
                map { $_ => { name => 'cn' } }
                  qw(listed unlisted api m2m closed selfrs attrrs selfgate ccgate),
                keys %FLOW
            },
            oidcRPMetaDataOptions => {
                listed   => client('listed'),
                unlisted => client('unlisted'),

                # Users other than dwho; any client listed here
                api => rs(
                    'api', $API,
                    oidcRPMetaDataOptionsRIAuthorizedRP => 'listed, other',
                    oidcRPMetaDataOptionsRule           => '$uid ne "dwho"',
                    oidcRPMetaDataOptionsRIScopes       =>
                      '{"api:read":"Read the API","shared":"Shared scope"}',
                ),

                # Machine-to-machine only
                m2m => rs(
                    'm2m', $M2M,
                    oidcRPMetaDataOptionsRIAuthorizedRP => 'listed',
                    oidcRPMetaDataOptionsRule           =>
                      '$_oidc_grant_type eq "clientcredentials"',
                ),

                # Nobody listed
                closed => rs(
                    'closed', $CLOSED,
                    oidcRPMetaDataOptionsRIScopes =>
                      '{"closed:read":"Read","shared":"Shared scope"}',
                ),

                # A resource server that is also the requesting client
                selfrs => rs( 'selfrs', $SELF_RS ),

                # An RS whose rule reads a positive user attribute, to exercise
                # online refresh with the real user session (GHSA-7gwf)
                attrrs => rs(
                    'attrrs', $ATTR,
                    oidcRPMetaDataOptionsRIAuthorizedRP => 'listed',
                    oidcRPMetaDataOptionsRule           => '$uid eq "french"',
                ),

                # An RI RS used as its own client, with its RIIdentifier
                # defaulting to its clientId: its audience rides every token it
                # issues, even without a resource param. The RS scope is gated
                # by a per-scope rule, so the RP stays usable by everyone
                # (GHSA-f9fr).
                selfgate => client(
                    'selfgate',
                    oidcRPMetaDataOptionsEnableRI => 1,
                    oidcRPMetaDataOptionsRIScopes =>
                      '{"self:read":"Self read"}',
                    oidcRPMetaDataOptionsRIScopeRules =>
                      '{"self:read":"$uid eq \"french\""}',
                ),

                # An RI client used for client_credentials whose RS scope
                # rule reads a client attribute ($_clientId). The scope is
                # resolved by getScope() (the oidcResolveScope hook) before
                # the client session exists, so the rule can only be
                # evaluated later, against the built client session. The
                # cc:deny scope, gated by a rule that never matches, proves
                # the rule really runs and is not simply skipped.
                ccgate => client(
                    'ccgate',
                    oidcRPMetaDataOptionsEnableRI => 1,
                    oidcRPMetaDataOptionsRIScopes =>
                      '{"cc:read":"Machine read","cc:deny":"Never"}',
                    oidcRPMetaDataOptionsRIScopeRules =>
                        '{"cc:read":"$_clientId eq \"ccgate\"",'
                      . '"cc:deny":"$_clientId eq \"nobody\""}',
                ),

                # One per flow, through $_oidc_grant_type
                map {
                    $_ => rs(
                        $_, $FLOW{$_},
                        oidcRPMetaDataOptionsRIAuthorizedRP => 'listed',
                        oidcRPMetaDataOptionsRule           =>
                          "\$_oidc_grant_type eq \"$_\"",
                      )
                } keys %FLOW
            },
            oidcServicePrivateKeySig => oidc_key_op_private_sig,
            oidcServicePublicKeySig  => oidc_cert_op_public_sig,
        }
    }
);

my %sid = map { $_ => login( $op, $_ ) } qw(french dwho);

sub auds {
    my ($aud) = @_;
    return !defined $aud ? () : ref $aud eq 'ARRAY' ? @$aud : ($aud);
}

sub has_aud {
    my ( $token, $expected ) = @_;
    my @aud = auds( id_token_payload($token)->{aud} );
    return scalar grep { $_ eq $expected } @aud;
}

sub resources {
    return map { 'resource=' . URI::Escape::uri_escape($_) } @_;
}

# authorize + code grant, returns the token response
sub grant {
    my ( $user, $client, $scope, @resources ) = @_;
    my $query = join '&',
      buildForm( {
            response_type => 'code',
            scope         => $scope,
            client_id     => $client,
            state         => 's',
            redirect_uri  => "http://$client.com/",
        }
      ),
      resources(@resources);
    my $res = $op->_get(
        '/oauth2/authorize',
        query  => $query,
        accept => 'text/html',
        cookie => "lemonldap=$sid{$user}",
    );
    my ($code) = expectRedirection( $res, qr#http://.*code=([^\&]*)# );
    return expectJSON( codeGrant( $op, $client, $code, "http://$client.com/" ) );
}

# authorize with an implicit or hybrid response type, returns the parameters
# of the fragment
sub front_channel {
    my ( $user, $client, $response_type, $scope, @resources ) = @_;
    my $query = join '&',
      buildForm( {
            response_type => $response_type,
            scope         => $scope,
            client_id     => $client,
            state         => 's',
            nonce         => 'n',
            redirect_uri  => "http://$client.com/",
        }
      ),
      resources(@resources);
    my $res = $op->_get(
        '/oauth2/authorize',
        query  => $query,
        accept => 'text/html',
        cookie => "lemonldap=$sid{$user}",
    );
    my ($fragment) =
      expectRedirection( $res, qr#^http://$client\.com/\#(.*)$# );
    return map { URI::Escape::uri_unescape($_) }
      map { split /=/, $_, 2 } split /&/, $fragment;
}

# scopes of an access token, from introspection
sub scopes {
    my ( $client, $token ) = @_;
    my $intro = expectJSON( introspect( $op, $client, $token ) );
    return map { $_ => 1 } split /\s+/, $intro->{scope} // '';
}

sub token_request {
    my ( $client, $params, @resources ) = @_;
    my $query = join '&', buildForm($params), resources(@resources);
    return $op->_post(
        '/oauth2/token',
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
        custom => {
                HTTP_AUTHORIZATION => 'Basic '
              . encode_base64( "$client:$client", '' )
        },
    );
}

sub client_credentials {
    my ( $client, @resources ) = @_;
    return expectJSON(
        token_request(
            $client,
            { grant_type => 'client_credentials', scope => 'read' },
            @resources
        )
    );
}

sub refresh {
    my ( $client, $refresh_token ) = @_;
    return expectJSON(
        token_request(
            $client,
            {
                grant_type    => 'refresh_token',
                refresh_token => $refresh_token
            }
        )
    );
}

subtest 'listed client gets the RS audience' => sub {
    my $t = grant( 'french', 'listed', 'openid', $API );
    ok( has_aud( $t->{access_token}, $API ), 'RS in aud' );
    my $intro =
      expectJSON( introspect( $op, 'listed', $t->{access_token} ) );
    ok( ( grep { $_ eq $API } auds( $intro->{aud} ) ),
        'RS in introspection aud' );
};

subtest 'unlisted client does not get the RS audience' => sub {
    my $t = grant( 'french', 'unlisted', 'openid', $API );
    ok( $t->{access_token}, 'token still issued' );
    ok( !has_aud( $t->{access_token}, $API ), 'RS not in aud' );
    my $intro =
      expectJSON( introspect( $op, 'unlisted', $t->{access_token} ) );
    ok( !( grep { $_ eq $API } auds( $intro->{aud} ) ),
        'RS not in introspection aud' );
};

subtest 'an RS that lists no client accepts none' => sub {
    my $t = grant( 'french', 'listed', 'openid', $CLOSED );
    ok( !has_aud( $t->{access_token}, $CLOSED ), 'RS not in aud' );
};

subtest 'a client may target itself' => sub {
    my $t = grant( 'french', 'selfrs', 'openid', $SELF_RS );
    ok( has_aud( $t->{access_token}, $SELF_RS ), 'own RS in aud' );
};

subtest 'user denied by the RS access rule does not get the audience' => sub {
    my $t = grant( 'dwho', 'listed', 'openid', $API );
    ok( $t->{access_token}, 'token still issued' );
    ok( !has_aud( $t->{access_token}, $API ), 'RS not in aud' );
};

subtest 'only the authorized resources are kept' => sub {
    my $t = grant( 'french', 'listed', 'openid', $API, $CLOSED, $M2M );
    ok( has_aud( $t->{access_token}, $API ), 'authorized RS in aud' );
    ok( !has_aud( $t->{access_token}, $CLOSED ), 'unlisted RS not in aud' );
    ok( !has_aud( $t->{access_token}, $M2M ), 'rule-denied RS not in aud' );
};

subtest 'refused RS: its scopes are stripped too' => sub {
    my $t = grant( 'french', 'unlisted', 'openid api:read shared', $API );
    ok( !has_aud( $t->{access_token}, $API ), 'RS not in aud' );
    my %scope = scopes( 'unlisted', $t->{access_token} );
    ok( $scope{openid},      'other scopes kept' );
    ok( !$scope{'api:read'}, 'RS scope stripped' );
    ok( !$scope{shared},     'shared RS scope stripped' );

    $t = grant( 'dwho', 'listed', 'openid api:read', $API );
    ok( !has_aud( $t->{access_token}, $API ), 'RS refused by its rule' );
    %scope = scopes( 'listed', $t->{access_token} );
    ok( !$scope{'api:read'}, 'RS scope stripped' );
};

subtest 'refused RS: a scope granted by an authorized RS is kept' => sub {

    # Both orders: the decision must not depend on the order of resources
    for my $order ( [ $CLOSED, $API ], [ $API, $CLOSED ] ) {
        my $t = grant( 'french', 'listed', 'openid api:read closed:read shared',
            @$order );
        ok( has_aud( $t->{access_token}, $API ),     'authorized RS in aud' );
        ok( !has_aud( $t->{access_token}, $CLOSED ), 'refused RS not in aud' );
        my %scope = scopes( 'listed', $t->{access_token} );
        ok( $scope{'api:read'},     'scope of the authorized RS kept' );
        ok( $scope{shared},         'scope also granted by the RS kept' );
        ok( !$scope{'closed:read'}, 'scope of the refused RS stripped' );
    }
};

subtest 'RS rule sees the authorizationcode grant type' => sub {
    my $t = grant( 'french', 'listed', 'openid', values %FLOW );
    ok( has_aud( $t->{access_token}, $FLOW{authorizationcode} ),
        'code flow allowed' );
    ok( !has_aud( $t->{access_token}, $FLOW{$_} ), "$_ RS refused" )
      for qw(implicit hybrid);
};

subtest 'RS rule sees the implicit and hybrid grant types' => sub {
    for my $flow (
        [ implicit => 'id_token token' ],
        [ hybrid   => 'code id_token token' ]
      )
    {
        my ( $name, $response_type ) = @$flow;
        my %prms = front_channel( 'french', 'listed', $response_type, 'openid',
            values %FLOW );
        ok( $prms{access_token}, "$name: access token issued" );
        for ( sort keys %FLOW ) {
            if ( $_ eq $name ) {
                ok( has_aud( $prms{access_token}, $FLOW{$_} ),
                    "$name: $_ RS allowed" );
            }
            else {
                ok( !has_aud( $prms{access_token}, $FLOW{$_} ),
                    "$name: $_ RS refused" );
            }
        }
    }
};

subtest 'client_credentials: listed client gets the RS audience' => sub {
    my $t = client_credentials( 'listed', $API, $M2M );
    ok( has_aud( $t->{access_token}, $API ), 'RS in aud' );
    ok( has_aud( $t->{access_token}, $M2M ),
        'RS rule sees the clientcredentials grant type' );
};

subtest 'client_credentials: unlisted client does not get the audience' =>
  sub {
    my $t = client_credentials( 'unlisted', $API );
    ok( $t->{access_token}, 'token still issued' );
    ok( !has_aud( $t->{access_token}, $API ), 'RS not in aud' );
  };

# GHSA-f9fr (client_credentials path): the RS scope rule reads a client
# attribute ($_clientId). client_credentials resolves the scope through
# getScope() before the client session exists and before this plugin's
# handleClientCredentials runs. Gating the RS scope at the getScope() pass
# judged the rule against the empty request session, wrongly denied it and
# left no granted scope, so the whole grant failed with invalid_scope.
# The rule must instead be evaluated against the built client session.
subtest 'client_credentials: RS scope gated against the client session' => sub {
    my $t = expectJSON(
        token_request(
            'ccgate',
            {
                grant_type => 'client_credentials',
                scope      => 'cc:read cc:deny'
            },
        )
    );
    ok( $t->{access_token}, 'token issued (not invalid_scope)' );
    my %s = scopes( 'ccgate', $t->{access_token} );
    ok( $s{'cc:read'},  'RS scope granted by the client-attribute rule' );
    ok( !$s{'cc:deny'}, 'RS scope denied by its rule is still stripped' );
};

subtest 'refresh keeps an authorized audience' => sub {
    my $t = grant( 'french', 'listed', 'openid offline_access', $API );
    ok( $t->{refresh_token}, 'refresh token issued' );
    my $r = refresh( 'listed', $t->{refresh_token} );
    ok( has_aud( $r->{access_token}, $API ), 'RS still in aud' );
};

subtest 'refresh drops an audience the RS no longer authorizes' => sub {
    my $t = grant( 'french', 'listed', 'openid offline_access', $API );
    ok( has_aud( $t->{access_token}, $API ), 'RS in aud at first' );

    # The operator removes the client from the RS list afterwards
    my $opts =
      $op->p->loadedModules->{'Lemonldap::NG::Portal::Plugins::OIDCResourceIndicators'}
      ->oidc->rpOptions->{api};
    local $opts->{oidcRPMetaDataOptionsRIAuthorizedRP} = 'other';

    my $r = refresh( 'listed', $t->{refresh_token} );
    ok( $r->{access_token}, 'refresh still works' );
    ok( !has_aud( $r->{access_token}, $API ), 'RS no longer in aud' );
};

# GHSA-7gwf: on an online refresh (no offline_access) the RS access rules
# must be evaluated against the token subject's attributes. Before the fix the
# rules saw an empty session, so an RS whose rule reads a positive attribute
# ($uid eq "french") was wrongly dropped on refresh.
subtest 'online refresh evaluates RS rules with the user session' => sub {
    my $t = grant( 'french', 'listed', 'openid', $ATTR );
    ok( has_aud( $t->{access_token}, $ATTR ), 'code grant: RS in aud' );
    ok( $t->{refresh_token}, 'online refresh token issued' );

    my $r = refresh( 'listed', $t->{refresh_token} );
    ok( has_aud( $r->{access_token}, $ATTR ),
        'online refresh keeps the RS whose rule the user still satisfies' );
};

# GHSA-f9fr: the RS scope rules must run even when the request carries no
# `resource`, because the token already carries the RS audience (here the RS
# is its own client, so its identifier is on every token it issues). Before
# the fix, leaving out `resource` skipped the rule and the scope passed.
subtest 'RS scopes are gated even without a resource param' => sub {
    my $t = grant( 'french', 'selfgate', 'openid self:read' );    # no resource
    my %s = scopes( 'selfgate', $t->{access_token} );
    ok( $s{'self:read'}, 'allowed user keeps the RS scope' );

    $t = grant( 'dwho', 'selfgate', 'openid self:read' );         # no resource
    my %sd = scopes( 'selfgate', $t->{access_token} );
    ok( $sd{openid},       'other scopes kept' );
    ok( !$sd{'self:read'}, 'RS scope stripped for the denied user' );
};

clean_sessions();
done_testing();
