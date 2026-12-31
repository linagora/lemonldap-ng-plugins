use warnings;
use Test::More;
use strict;
use IO::String;
use JSON;
use MIME::Base64;
use URI::Escape qw(uri_escape);

# Everything that turns a code or a token into another token must refuse what
# belongs to a revoked grant, and the tokens it issues must stay in the grant.

BEGIN {
    require 't/test-lib.pm';
    require 't/oidc-lib.pm';
}

my $TT       = 'urn:ietf:params:oauth:token-type:';
my $CALLBACK = 'http://client.com/';

my $op    = op();
my $idpId = login( $op, 'french' );
my $oidc =
  $op->p->loadedModules->{'Lemonldap::NG::Portal::Issuer::OpenIDConnect'};

sub code {
    my ( $rp, %params ) = @_;
    return codeAuthorize(
        $op, $idpId,
        {
            response_type => 'code',
            scope         => 'openid profile offline_access',
            client_id     => $rp,
            redirect_uri  => $CALLBACK,
            %params,
        }
    );
}

# Tokens of a new grant (or of no grant with grant_management_action undef)
sub tokens {
    my ( $rp, %params ) = @_;
    %params = ( grant_management_action => 'create', %params );
    delete $params{grant_management_action}
      unless $params{grant_management_action};
    return expectJSON( codeGrant( $op, $rp, code( $rp, %params ), $CALLBACK ) );
}

sub revoke {
    my ( $rp, $grant_id ) = @_;
    my $res = $op->_get(
        "/oauth2/grants/$grant_id",
        accept => 'application/json',
        custom => {
            REQUEST_METHOD     => 'DELETE',
            HTTP_AUTHORIZATION => 'Basic ' . encode_base64( "$rp:$rp", '' ),
        },
    );
    is( $res->[0], 204, 'Grant revoked' );
}

sub exchange {
    my ( $rp, $type, $token, %params ) = @_;
    return tokenExchange(
        $op, $rp,
        subject_token      => $token,
        subject_token_type => $TT . $type,
        %params
    );
}

sub idJag {
    my ( $rp, $type, $token ) = @_;
    return exchange(
        $rp, $type, $token,
        requested_token_type => $TT . 'id-jag',
        audience             => 'https://api.partner.com/',
    );
}

sub nativeSso {
    my ( $rp, $tokens ) = @_;
    return exchange(
        $rp, 'id_token',
        $tokens->{id_token},
        audience         => 'http://auth.op.com/',
        actor_token      => $tokens->{device_secret},
        actor_token_type =>
          'urn:x-oath:params:oauth:token-type:device-secret',
    );
}

sub refresh { return refreshGrant( $op, @_ ) }

sub expectInvalidGrant {
    my ( $res, $msg ) = @_;
    local $Test::Builder::Level = $Test::Builder::Level + 1;
    my $body = eval { from_json( $res->[2]->[0] ) } || {};
    ok( ( $res->[0] == 400 and ( $body->{error} // '' ) eq 'invalid_grant' ),
        "$msg: invalid_grant" )
      or diag explain $res;
}

foreach my $rp (qw(opaque jwt)) {

    subtest "$rp: exchanged tokens stay in the grant" => sub {
        my $tokens = tokens($rp);
        my $grant  = $tokens->{grant_id};
        ok( $grant, 'Got a grant' );
        is( expectJSON( introspect( $op, $rp, $tokens->{access_token} ) )
              ->{grant_id},
            $grant, 'The access token carries it' );

        my $own =
          expectJSON( exchange( $rp, 'access_token', $tokens->{access_token} )
          );
        my $other = expectJSON(
            exchange(
                $rp, 'access_token', $tokens->{access_token},
                audience => 'target'
            )
        );
        my @all = ( [ $rp => $own ], [ target => $other ] );

        # Before 2.24, the core cannot exchange an exchanged token again
        push @all,
          [
            $rp => expectJSON(
                exchange( $rp, 'access_token', $own->{access_token} )
            )
          ]
          if $oidc->can('_oidcAct');

        foreach (@all) {
            my ( $client, $t ) = @$_;
            is( expectJSON( introspect( $op, $client, $t->{access_token} ) )
                  ->{grant_id},
                $grant, "Exchanged token for $client keeps the grant" );
            ok( $t->{refresh_token}, 'Got a refresh token' );
            is( refresh( $client, $t->{refresh_token} )->[0],
                200, '... which works' );
        }

        revoke( $rp, $grant );
        expectInvalidGrant( refresh( $_->[0], $_->[1]->{refresh_token} ),
            "Refresh token of an exchange for $_->[0]" )
          foreach (@all);
    };

    subtest "$rp: tokens of a revoked grant cannot be exchanged" => sub {
        my $tokens = tokens($rp);
        my $child =
          expectJSON( exchange( $rp, 'access_token', $tokens->{access_token} )
          );
        is( idJag( $rp, 'refresh_token', $tokens->{refresh_token} )->[0],
            200, 'ID-JAG before the revocation' );

        revoke( $rp, $tokens->{grant_id} );

        foreach my $at ( $tokens->{access_token}, $child->{access_token} ) {
            is_deeply( expectJSON( introspect( $op, $rp, $at ) ),
                { active => JSON::false }, 'Access token is inactive' );
        }
        expectInvalidGrant( idJag( $rp, 'id_token', $tokens->{id_token} ),
            'ID-JAG from the ID token' );
        expectInvalidGrant(
            idJag( $rp, 'refresh_token', $tokens->{refresh_token} ),
            'ID-JAG from the refresh token' );
        expectInvalidGrant(
            idJag( $rp, 'access_token', $child->{access_token} ),
            'ID-JAG from an exchanged access token' );
        expectInvalidGrant(
            exchange( $rp, 'access_token', $tokens->{access_token} ),
            'Token exchange' );
        expectInvalidGrant( refresh( $rp, $child->{refresh_token} ),
            'Refresh of the exchanged token' );
    };

    subtest "$rp: tokens issued by a refresh" => sub {
        my $tokens = tokens($rp);
        my $new    = expectJSON( refresh( $rp, $tokens->{refresh_token} ) );
        revoke( $rp, $tokens->{grant_id} );
        expectInvalidGrant( idJag( $rp, 'id_token', $new->{id_token} ),
            'ID-JAG from the new ID token' );
        expectInvalidGrant(
            exchange( $rp, 'access_token', $new->{access_token} ),
            'Token exchange of the new access token' );
    };

    subtest "$rp: tokens without a grant are not affected" => sub {
        my $tokens = tokens( $rp, grant_management_action => undef );
        ok( !$tokens->{grant_id}, 'No grant' );
        my $child =
          expectJSON( exchange( $rp, 'access_token', $tokens->{access_token} )
          );
        ok( !$child->{grant_id}, 'No grant after the exchange' );
        is( refresh( $rp, $child->{refresh_token} )->[0], 200, 'Refresh' );
        is( idJag( $rp, $_, $tokens->{$_} )->[0], 200, "ID-JAG from $_" )
          foreach (qw(id_token refresh_token access_token));
        ok( expectJSON( introspect( $op, $rp, $tokens->{access_token} ) )
              ->{active},
            'Access token is active' );
    };
}

subtest 'ID token without grant: a revoked grant gives it no scope' => sub {

    # The ID-JAG issuer falls back to a refresh token of the same sid
    my $plain = tokens( 'opaque', grant_management_action => undef );
    my %revoked;
    foreach ( 1 .. 5 ) {
        my $grant = tokens('opaque')->{grant_id};
        revoke( opaque => $grant );
        $revoked{$grant} = 1;
    }
    my $jag = $op->p->loadedModules->{
        'Lemonldap::NG::Portal::Plugins::OIDCIdentityAssertionGrant'};
    no warnings 'redefine';
    local *Lemonldap::NG::Portal::Plugins::OIDCIdentityAssertionGrant::_sidIndexId
      = sub { 'f' x 64 };
    my $req  = Lemonldap::NG::Portal::Main::Request->new( {
            REQUEST_URI => '/oauth2/token',
            PATH_INFO   => '/oauth2/token',
        }
    );
    $req->init( $op->p->conf );
    my $data = $jag->_getDataFromIdToken( $req, 'opaque', $plain->{id_token} );
    ok( $data, 'A refresh token session was found' );
    my $ctx = $data->{_grant_ctx} || {};
    ok( !$revoked{ $ctx->{grant_id} // '' },
        '... which is not of a revoked grant' );
};

subtest 'Authorization code issued before the revocation' => sub {
    my $grant = tokens('opaque')->{grant_id};
    my $code  = code(
        'opaque',
        grant_management_action => 'update',
        grant_id                => $grant
    );
    revoke( opaque => $grant );
    expectInvalidGrant( codeGrant( $op, 'opaque', $code, $CALLBACK ),
        'Code of a revoked grant' );
};

subtest 'Grant that cannot be read' => sub {
    my $tokens = tokens('opaque');
    {
        no warnings 'redefine';
        local *Lemonldap::NG::Portal::Plugins::OIDCGrantManagement::_loadGrant =
          sub { return undef };
        expectInvalidGrant( refresh( 'opaque', $tokens->{refresh_token} ),
            'During the failure' );
    }
    is( refresh( 'opaque', $tokens->{refresh_token} )->[0],
        200, 'The refresh token still works afterwards' );
};

subtest 'Native SSO' => sub {
    my $tokens = tokens( 'jwt', scope => 'openid offline_access device_sso' );
    ok( $tokens->{device_secret}, 'Got a device_secret' );
    my $app = expectJSON( nativeSso( 'jwt', $tokens ) );
    ok( $app->{refresh_token}, 'Got a refresh token' );
    is( refresh( 'jwt', $app->{refresh_token} )->[0], 200, '... which works' );

    is( expectJSON( introspect( $op, 'jwt', $app->{access_token} ) )
          ->{grant_id},
        $tokens->{grant_id}, 'Its access token is in the grant' );

    revoke( jwt => $tokens->{grant_id} );
    is_deeply(
        expectJSON( introspect( $op, 'jwt', $app->{access_token} ) ),
        { active => JSON::false },
        '... and inactive after the revocation'
    );
    expectInvalidGrant( refresh( 'jwt', $app->{refresh_token} ),
        'Refresh token of the other application' );
    expectInvalidGrant( exchange( 'jwt', 'access_token', $app->{access_token} ),
        'Exchange of the access token of the other application' );
    expectInvalidGrant( nativeSso( 'jwt', $tokens ), 'device_secret' );
};

subtest 'Access token linked to the grant by its refresh token only' => sub {
    my $tokens = tokens('opaque');

    my $at     =
      expectJSON( refresh( 'opaque', $tokens->{refresh_token} ) )
      ->{access_token};
    ok( $oidc->getAccessToken($at)->data->{offline_session_id},
        'Offline access token' );
    my $gm = $op->p->loadedModules->{
        'Lemonldap::NG::Portal::Plugins::OIDCGrantManagement'};

    # As those issued before the plugin recorded the grant on them
    $gm->_updateToken( $at, { grant_id => undef } );
    ok( !$oidc->getAccessToken($at)->data->{grant_id}, 'Without grant_id' );
    is( expectJSON( introspect( $op, 'opaque', $at ) )
          ->{grant_id},
        $tokens->{grant_id}, 'Introspection gives the grant' );
    revoke( opaque => $tokens->{grant_id} );
    is_deeply(
        expectJSON( introspect( $op, 'opaque', $at ) ),
        { active => JSON::false },
        'Inactive after the revocation'
    );
};

subtest 'Grant revoked by another node' => sub {
    my $tokens = tokens('opaque');
    is( refresh( 'opaque', $tokens->{refresh_token} )->[0],
        200, 'Refresh before the revocation' );

    # Not through the local cache of this node
    my $grant = Lemonldap::NG::Common::Session->new( {
            $oidc->_storeOpts,
            hashStore => $op->p->conf->{hashedSessionStore},
            id        => $tokens->{grant_id},
        }
    );
    ok( $grant->remove, 'Grant removed from the global storage' );
    expectInvalidGrant( refresh( 'opaque', $tokens->{refresh_token} ),
        'Refresh token' );
};

subtest 'Foreign subject tokens are left to the other plugins' => sub {
    foreach my $token ( 'syt_foreign', "\x{e9}t\x{e9}", 'a.b.c', 'a.b.c.d.e',
        '../../etc/passwd' )
    {
        my $req = Lemonldap::NG::Portal::Main::Request->new( {
                REQUEST_URI  => '/oauth2/token',
                PATH_INFO    => '/oauth2/token',
                QUERY_STRING => buildForm( { subject_token => $token } ),
            }
        );
        my $gm = $op->p->loadedModules->{
            'Lemonldap::NG::Portal::Plugins::OIDCGrantManagement'};
        is(
            $gm->restoreOnTokenEndpoint(
                $req, 'opaque',
                'urn:ietf:params:oauth:grant-type:token-exchange'
            ),
            0,
            'PE_OK'
        );
    }
};

# Token exchange with a raw list of parameters, which may be repeated
sub rawExchange {
    my ( $client, @params ) = @_;
    my @query;
    while ( my ( $k, $v ) = splice( @params, 0, 2 ) ) {
        push @query, "$k=" . uri_escape($v);
    }
    my $query = join '&', @query;
    return $op->_post(
        '/oauth2/token',
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
        custom => {
            HTTP_AUTHORIZATION => 'Basic '
              . encode_base64( "$client:$client", '' ),
        },
    );
}

# Messages logged by $plugin during $code
sub logsOf {
    my ( $plugin, $code ) = @_;
    my ( @logs, %saved );
    no strict 'refs';
    no warnings 'redefine';
    foreach my $class ( map { ref $_ } $plugin->logger, $plugin->userLogger ) {
        foreach my $level (qw(debug info notice warn error)) {
            my $name = "${class}::$level";
            next if exists $saved{$name};
            $saved{$name} = $class->can($level);
            *{$name} = sub {
                push @logs, $_[1] if scalar(caller) eq ref $plugin;
            };
        }
    }
    my $res = eval { $code->() };
    my $err = $@;
    foreach ( keys %saved ) {
        if ( $saved{$_} ) { *{$_} = $saved{$_} }

        # The class has no such method, AUTOLOAD does it
        else { undef *{$_} }
    }
    die $err if $err;
    return ( $res, @logs );
}

# The value sent is "x\nforged": it must be logged, on a single line
sub expectOneLine {
    my ( $plugin, $name, $code ) = @_;
    my ( $res, @logs ) = logsOf( $plugin, $code );
    ok( ( grep { /x.forged/s } @logs ), "$name: value logged" );
    ok( !( grep { /[\r\n]/ } @logs ), "$name: on one line" )
      or diag explain \@logs;
    return $res;
}

subtest 'Repeated parameters cannot detach a token from its grant' => sub {
    my $tokens = tokens('opaque');
    my $res    = rawExchange(
        'opaque',
        grant_type    => 'x',
        grant_type    => '_grant_ctx',
        grant_type    => 'none',
        grant_type    => 'x',
        grant_type    => 'urn:ietf:params:oauth:grant-type:token-exchange',
        subject_token => $tokens->{access_token},
    );
    is( $res->[0], 400, 'Refused' );
    is( from_json( $res->[2]->[0] )->{error},
        'invalid_request', 'invalid_request' );

    # Without the other plugins and the core, which may refuse it before
    my $gm = $op->p->loadedModules->{
        'Lemonldap::NG::Portal::Plugins::OIDCGrantManagement'};
    my $hook = sub {
        my $req = Lemonldap::NG::Portal::Main::Request->new( {
                REQUEST_URI  => '/oauth2/token',
                PATH_INFO    => '/oauth2/token',
                QUERY_STRING => $_[0],
            }
        );
        return $gm->restoreOnTokenEndpoint( $req, 'opaque',
            'urn:ietf:params:oauth:grant-type:token-exchange' );
    };
    isnt( $hook->('grant_type=a&grant_type=b'), 0, 'Refused by the plugin' );
    is( $hook->('audience=a&audience=b&resource=a&resource=b'),
        0, 'audience and resource may be repeated' );
};

subtest 'Unverified JWT as subject token' => sub {
    my $jwt = sub {
        my %claims = @_;
        return join '.',
          map { encode_base64( $_, '' ) =~ tr{+/=}{-_}dr }
          '{"alg":"RS256"}', JSON->new->ascii->encode( \%claims ), 'sig';
    };
    my $gm = $op->p->loadedModules->{
        'Lemonldap::NG::Portal::Plugins::OIDCGrantManagement'};
    my $gate = sub {
        my $token = $jwt->(@_);
        return sub {
            my $req = Lemonldap::NG::Portal::Main::Request->new( {
                    REQUEST_URI  => '/oauth2/token',
                    PATH_INFO    => '/oauth2/token',
                    QUERY_STRING => buildForm( { subject_token => $token } ),
                }
            );
            return $gm->restoreOnTokenEndpoint( $req, 'opaque',
                'urn:ietf:params:oauth:grant-type:token-exchange' );
        };
    };
    my $iss = 'http://auth.op.com/';
    is( $gate->( iss => 'https://other/', grant_id => 'x' )->(),
        0, 'Grant of another issuer: left to the other plugins' );
    isnt( $gate->( iss => $iss, grant_id => "\x{263a}" )->(),
        0, 'Unknown grant refused' );
    expectOneLine( $gm, 'grant_id', $gate->( iss => $iss, grant_id => "x\nforged" ) );
};

subtest 'log lines cannot be forged' => sub {
    my $gm = $op->p->loadedModules->{
        'Lemonldap::NG::Portal::Plugins::OIDCGrantManagement'};
    foreach (
        [ grant_management_action => "x\nforged" ],
        [ grant_management_action => 'update', grant_id => "x\nforged" ],
        [ grant_management_action => 'create', response_type => "x\nforged" ],
      )
    {
        my %params = @$_;
        my $query  = buildForm( {
                response_type => 'code',
                scope         => 'openid',
                client_id     => 'opaque',
                redirect_uri  => $CALLBACK,
                %params,
            }
        );

        # The hook itself: the core may refuse the response type before
        my $req = Lemonldap::NG::Portal::Main::Request->new( {
                REQUEST_URI  => '/oauth2/authorize',
                PATH_INFO    => '/oauth2/authorize',
                QUERY_STRING => $query,
            }
        );
        expectOneLine(
            $gm,
            join( ' ', sort keys %params ),
            sub {
                $gm->parseGrantManagementParam(
                    $req,
                    {
                        client_id     => 'opaque',
                        response_type => $params{response_type} || 'code',
                    }
                );
            }
        );
    }
};

clean_sessions();
done_testing();

sub op {
    my %common = (
        oidcRPMetaDataOptionsIDTokenSignAlg              => 'RS256',
        oidcRPMetaDataOptionsAccessTokenExpiration       => 3600,
        oidcRPMetaDataOptionsBypassConsent               => 1,
        oidcRPMetaDataOptionsRedirectUris                => $CALLBACK,
        oidcRPMetaDataOptionsAllowOffline                => 1,
        oidcRPMetaDataOptionsAllowIdJagGrant             => 1,
        oidcRPMetaDataOptionsAllowNativeSso              => 1,
        oidcRPMetaDataOptionsGrantManagement             => 'allowed',
    );
    return LLNG::Manager::Test->new( {
            ini => {
                domain         => 'op.com',
                portal         => 'http://auth.op.com/',
                authentication => 'Demo',
                userDB         => 'Same',
                customPlugins  => '::Plugins::OIDCIdentityAssertionGrant, '
                  . '::Plugins::OIDCGrantManagement',
                issuerDBOpenIDConnectActivation       => 1,
                oidcServiceMetaDataGrantManagementURI => 'grants',
                oidcServiceAllowOffline               => 1,
                oidcRPMetaDataExportedVars            => {
                    map { $_ => { email => 'mail', name => 'cn' } }
                      qw(opaque jwt target)
                },
                oidcRPMetaDataOptions => {
                    opaque => {
                        %common,
                        oidcRPMetaDataOptionsClientID     => 'opaque',
                        oidcRPMetaDataOptionsClientSecret => 'opaque',
                    },
                    jwt => {
                        %common,
                        oidcRPMetaDataOptionsClientID           => 'jwt',
                        oidcRPMetaDataOptionsClientSecret       => 'jwt',
                        oidcRPMetaDataOptionsAccessTokenJWT     => 1,
                        oidcRPMetaDataOptionsAccessTokenSignAlg => 'RS256',
                    },

                    # Target of the exchanges and of the ID-JAGs
                    target => {
                        oidcRPMetaDataOptionsClientID           => 'target',
                        oidcRPMetaDataOptionsClientSecret       => 'target',
                        oidcRPMetaDataOptionsIDTokenSignAlg     => 'RS256',
                        oidcRPMetaDataOptionsAllowOffline       => 1,
                        oidcRPMetaDataOptionsRedirectUris       => $CALLBACK,
                        oidcRPMetaDataOptionsTokenXAuthorizedRP => 'opaque jwt',
                        oidcRPMetaDataOptionsIdJagAudience      =>
                          'https://api.partner.com/',
                    },
                },
                oidcServicePrivateKeySig => oidc_key_op_private_sig,
                oidcServicePublicKeySig  => oidc_cert_op_public_sig,
            }
        }
    );
}
