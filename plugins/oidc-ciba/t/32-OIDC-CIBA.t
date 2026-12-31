use warnings;
use Test::More;
use strict;
use IO::String;
use LWP::UserAgent;
use LWP::Protocol::PSGI;
use MIME::Base64;
use Crypt::JWT qw(encode_jwt);
use JSON       qw(from_json to_json);

BEGIN {
    require 't/test-lib.pm';
    require 't/oidc-lib.pm';
}

my $debug = 'error';

# A login_hint carrying an LDAP-filter / userControl-breaking character must be
# refused before any backend lookup; this account would otherwise resolve and
# reach the authentication channel (GHSA-gjp9).
require Lemonldap::NG::Portal::UserDB::Demo;
$Lemonldap::NG::Portal::UserDB::Demo::demoAccounts{'d*who'} = {
    uid  => 'd*who',
    cn   => 'Star',
    mail => 'star@op.com',
};

# Track CIBA notification requests
my @ciba_notifications;

# Track ping notifications to RP
my @ping_notifications;

# Mock the external authentication channel and RP ping endpoint
LWP::Protocol::PSGI->register(
    sub {
        my $req = Plack::Request->new(@_);
        if ( $req->uri =~ m#^http://ciba-channel/notify# ) {

            # Store the notification for later verification
            my $body = from_json( $req->content );
            push @ciba_notifications, $body;

            return [
                200, [ 'Content-Type' => 'application/json' ],
                ['{"result":"ok"}']
            ];
        }
        elsif ( $req->uri =~ m#^http://rp-ping.example.com/ciba/notify# ) {

            # Store ping notification for RP
            my $body = from_json( $req->content );
            push @ping_notifications, $body;

            return [ 204, [], [] ];
        }
        return [ 404, [], ['Not found'] ];
    }
);

# Initialization
my $op = LLNG::Manager::Test->new( {
        ini => {
            logLevel                        => $debug,
            domain                          => 'op.com',
            portal                          => 'http://auth.op.com/',
            authentication                  => 'Demo',
            userDB                          => 'Same',
            customPlugins                   => '::Plugins::OIDCCIBA',
            issuerDBOpenIDConnectActivation => 1,
            oidcRPMetaDataExportedVars      => {
                rp => {
                    "email" => "mail",
                    "name"  => "cn",
                }
            },
            oidcRPMetaDataOptions => {
                rp => {
                    oidcRPMetaDataOptionsDisplayName           => "RP",
                    oidcRPMetaDataOptionsIDTokenExpiration     => 3600,
                    oidcRPMetaDataOptionsIDTokenSignAlg        => "RS256",
                    oidcRPMetaDataOptionsClientID              => "rpid",
                    oidcRPMetaDataOptionsClientSecret          => "rpsecret",
                    oidcRPMetaDataOptionsUserIDAttr            => "",
                    oidcRPMetaDataOptionsAccessTokenExpiration => 3600,
                    oidcRPMetaDataOptionsBypassConsent         => 1,
                    oidcRPMetaDataOptionsRefreshToken          => 1,
                    oidcRPMetaDataOptionsAllowCIBA             => 1,
                    oidcRPMetaDataOptionsCIBAMode              => 'poll',
                    oidcRPMetaDataOptionsRedirectUris => 'http://rp.com/',
                },
                rp_mail => {
                    oidcRPMetaDataOptionsDisplayName       => "RP Mail Sub",
                    oidcRPMetaDataOptionsIDTokenExpiration => 3600,
                    oidcRPMetaDataOptionsIDTokenSignAlg    => "RS256",
                    oidcRPMetaDataOptionsClientID          => "rpid_mail",
                    oidcRPMetaDataOptionsClientSecret      => "rpsecret_mail",
                    oidcRPMetaDataOptionsUserIDAttr        => "mail",
                    oidcRPMetaDataOptionsAccessTokenExpiration => 3600,
                    oidcRPMetaDataOptionsBypassConsent         => 1,
                    oidcRPMetaDataOptionsAllowCIBA             => 1,
                    oidcRPMetaDataOptionsCIBAMode              => 'poll',
                    oidcRPMetaDataOptionsRedirectUris => 'http://rp.com/',
                },
                rp_no_ciba => {
                    oidcRPMetaDataOptionsDisplayName           => "RP No CIBA",
                    oidcRPMetaDataOptionsIDTokenExpiration     => 3600,
                    oidcRPMetaDataOptionsIDTokenSignAlg        => "RS256",
                    oidcRPMetaDataOptionsClientID              => "rpid2",
                    oidcRPMetaDataOptionsClientSecret          => "rpsecret2",
                    oidcRPMetaDataOptionsUserIDAttr            => "",
                    oidcRPMetaDataOptionsAccessTokenExpiration => 3600,
                    oidcRPMetaDataOptionsBypassConsent         => 1,
                    oidcRPMetaDataOptionsAllowCIBA             => 0,
                },
                rp_ping => {
                    oidcRPMetaDataOptionsDisplayName       => "RP Ping Mode",
                    oidcRPMetaDataOptionsIDTokenExpiration => 3600,
                    oidcRPMetaDataOptionsIDTokenSignAlg    => "RS256",
                    oidcRPMetaDataOptionsClientID          => "rpid_ping",
                    oidcRPMetaDataOptionsClientSecret      => "rpsecret_ping",
                    oidcRPMetaDataOptionsUserIDAttr        => "",
                    oidcRPMetaDataOptionsAccessTokenExpiration    => 3600,
                    oidcRPMetaDataOptionsBypassConsent            => 1,
                    oidcRPMetaDataOptionsRefreshToken             => 1,
                    oidcRPMetaDataOptionsAllowCIBA                => 1,
                    oidcRPMetaDataOptionsCIBAMode                 => 'ping',
                    oidcRPMetaDataOptionsCIBANotificationEndpoint =>
                      'http://rp-ping.example.com/ciba/notify',
                },
                rp_ruled => {
                    oidcRPMetaDataOptionsDisplayName           => "RP ruled",
                    oidcRPMetaDataOptionsIDTokenExpiration     => 3600,
                    oidcRPMetaDataOptionsIDTokenSignAlg        => "RS256",
                    oidcRPMetaDataOptionsClientID              => "rpid_ruled",
                    oidcRPMetaDataOptionsClientSecret          => "rpsecret_ruled",
                    oidcRPMetaDataOptionsUserIDAttr            => "",
                    oidcRPMetaDataOptionsAccessTokenExpiration => 3600,
                    oidcRPMetaDataOptionsBypassConsent         => 1,
                    oidcRPMetaDataOptionsRefreshToken          => 1,
                    oidcRPMetaDataOptionsAllowCIBA             => 1,
                    oidcRPMetaDataOptionsCIBAMode              => 'poll',
                    oidcRPMetaDataOptionsRule                  => '$uid eq "dwho"',
                    oidcRPMetaDataOptionsRedirectUris => 'http://rp.com/',
                },
                rp_scope => {
                    oidcRPMetaDataOptionsDisplayName           => "RP scope",
                    oidcRPMetaDataOptionsIDTokenExpiration     => 3600,
                    oidcRPMetaDataOptionsIDTokenSignAlg        => "RS256",
                    oidcRPMetaDataOptionsClientID              => "rpid_scope",
                    oidcRPMetaDataOptionsClientSecret          => "rpsecret_scope",
                    oidcRPMetaDataOptionsUserIDAttr            => "",
                    oidcRPMetaDataOptionsAccessTokenExpiration => 3600,
                    oidcRPMetaDataOptionsBypassConsent         => 1,
                    oidcRPMetaDataOptionsRefreshToken          => 1,
                    oidcRPMetaDataOptionsAllowCIBA             => 1,
                    oidcRPMetaDataOptionsCIBAMode              => 'poll',
                    oidcRPMetaDataOptionsRedirectUris => 'http://rp.com/',
                },
                rp_mfa => {
                    oidcRPMetaDataOptionsDisplayName           => "rp_mfa",
                    oidcRPMetaDataOptionsIDTokenExpiration     => 3600,
                    oidcRPMetaDataOptionsIDTokenSignAlg        => "RS256",
                    oidcRPMetaDataOptionsClientID              => "rpid_mfa",
                    oidcRPMetaDataOptionsClientSecret          => "rpsecret_mfa",
                    oidcRPMetaDataOptionsUserIDAttr            => "",
                    oidcRPMetaDataOptionsAccessTokenExpiration => 3600,
                    oidcRPMetaDataOptionsBypassConsent         => 1,
                    oidcRPMetaDataOptionsAllowCIBA             => 1,
                    oidcRPMetaDataOptionsCIBAMode              => 'poll',
                    oidcRPMetaDataOptionsAuthnLevel => 3,
                },
                rp_low => {
                    oidcRPMetaDataOptionsDisplayName           => "rp_low",
                    oidcRPMetaDataOptionsIDTokenExpiration     => 3600,
                    oidcRPMetaDataOptionsIDTokenSignAlg        => "RS256",
                    oidcRPMetaDataOptionsClientID              => "rpid_low",
                    oidcRPMetaDataOptionsClientSecret          => "rpsecret_low",
                    oidcRPMetaDataOptionsUserIDAttr            => "",
                    oidcRPMetaDataOptionsAccessTokenExpiration => 3600,
                    oidcRPMetaDataOptionsBypassConsent         => 1,
                    oidcRPMetaDataOptionsAllowCIBA             => 1,
                    oidcRPMetaDataOptionsCIBAMode              => 'poll',
                    oidcRPMetaDataOptionsAuthnLevel => 1,
                },
                rp_level_rule => {
                    oidcRPMetaDataOptionsDisplayName           => "rp_level_rule",
                    oidcRPMetaDataOptionsIDTokenExpiration     => 3600,
                    oidcRPMetaDataOptionsIDTokenSignAlg        => "RS256",
                    oidcRPMetaDataOptionsClientID              => "rpid_level_rule",
                    oidcRPMetaDataOptionsClientSecret          => "rpsecret_level_rule",
                    oidcRPMetaDataOptionsUserIDAttr            => "",
                    oidcRPMetaDataOptionsAccessTokenExpiration => 3600,
                    oidcRPMetaDataOptionsBypassConsent         => 1,
                    oidcRPMetaDataOptionsAllowCIBA             => 1,
                    oidcRPMetaDataOptionsCIBAMode              => 'poll',
                    oidcRPMetaDataOptionsRule => '$authenticationLevel >= 3',
                },
                rp_public => {
                    oidcRPMetaDataOptionsDisplayName           => "RP public",
                    oidcRPMetaDataOptionsIDTokenExpiration     => 3600,
                    oidcRPMetaDataOptionsIDTokenSignAlg        => "RS256",
                    oidcRPMetaDataOptionsClientID              => "rpid_public",
                    oidcRPMetaDataOptionsPublic                => 1,
                    oidcRPMetaDataOptionsUserIDAttr            => "",
                    oidcRPMetaDataOptionsAccessTokenExpiration => 3600,
                    oidcRPMetaDataOptionsBypassConsent         => 1,
                    oidcRPMetaDataOptionsAllowCIBA             => 1,
                    oidcRPMetaDataOptionsCIBAMode              => 'poll',
                    oidcRPMetaDataOptionsRedirectUris => 'http://rp.com/',
                },
            },
            oidcRPMetaDataScopeRules => {
                rp_scope => { never => '0' },
            },
            oidcServicePrivateKeySig => oidc_key_op_private_sig,
            oidcServicePublicKeySig  => oidc_cert_op_public_sig,

            # CIBA configuration
            oidcServiceMetaDataCibaURI              => 'bc-authorize',
            oidcServiceCibaExpiration               => 120,
            oidcServiceCibaMaxExpiration            => 300,
            oidcServiceCibaInterval                 => 5,
            oidcServiceCibaAuthenticationChannelUrl =>
              'http://ciba-channel/notify',
            oidcServiceCibaAuthenticationChannelSecret => 'channel_secret',
            oidcServiceCibaCallbackSecret              => 'callback_secret',
            oidcServiceMetaDataCibaCallbackURI         => 'ciba-callback',
        }
    }
);

my $res;

subtest "CIBA metadata" => sub {
    $res = $op->_get( "/.well-known/openid-configuration",
        accept => 'application/json', );
    my $metadata = expectJSON($res);

    ok( $metadata->{backchannel_authentication_endpoint},
        "CIBA endpoint in metadata" );
    like( $metadata->{backchannel_authentication_endpoint},
        qr/bc-authorize/, "CIBA endpoint URL correct" );

    ok( $metadata->{backchannel_token_delivery_modes_supported},
        "CIBA delivery modes in metadata" );
    is_deeply(
        $metadata->{backchannel_token_delivery_modes_supported},
        [ 'poll', 'ping' ],
        "CIBA delivery modes correct"
    );

    ok(
        grep { $_ eq 'urn:openid:params:grant-type:ciba' }
          @{ $metadata->{grant_types_supported} },
        "CIBA grant type in supported grants"
    );
};

subtest "CIBA backchannel authentication" => sub {
    @ciba_notifications = ();

    my $query = buildForm( {
            client_id     => 'rpid',
            client_secret => 'rpsecret',
            scope         => 'profile email',
            login_hint    => 'dwho',
        }
    );

    $res = $op->_post(
        "/oauth2/bc-authorize",
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
    );
    expectReject( $res, 400, "invalid_scope" );

    $query = buildForm( {
            client_id     => 'rpid',
            client_secret => 'rpsecret',
            scope         => 'openid profile',
        }
    );

    $res = $op->_post(
        "/oauth2/bc-authorize",
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
    );
    expectReject( $res, 400, "invalid_request" );

    $query = buildForm( {
            client_id     => 'rpid2',
            client_secret => 'rpsecret2',
            scope         => 'openid profile',
            login_hint    => 'dwho',
        }
    );

    $res = $op->_post(
        "/oauth2/bc-authorize",
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
    );
    expectReject( $res, 400, "unauthorized_client" );

    $query = buildForm( {
            client_id       => 'rpid',
            client_secret   => 'rpsecret',
            scope           => 'openid profile email',
            login_hint      => 'dwho',
            binding_message => 'Confirm payment of 50 EUR',
        }
    );

    $res = $op->_post(
        "/oauth2/bc-authorize",
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
    );
    my $payload = expectJSON($res);

    ok( $payload->{auth_req_id}, "Got auth_req_id" );
    ok( $payload->{expires_in},  "Got expires_in" );
    ok( $payload->{interval},    "Got interval" );

    # Verify notification was sent
    is( scalar(@ciba_notifications), 1, "One notification sent" );
    is( $ciba_notifications[0]->{login_hint},
        'dwho', "Notification contains login_hint" );
    is(
        $ciba_notifications[0]->{binding_message},
        'Confirm payment of 50 EUR',
        "Notification contains binding_message"
    );

    # Store auth_req_id for later tests
    $ENV{CIBA_AUTH_REQ_ID} = $payload->{auth_req_id};
};

subtest "CIBA unknown login_hint" => sub {
    @ciba_notifications = ();

    my $query = buildForm( {
            client_id     => 'rpid',
            client_secret => 'rpsecret',
            scope         => 'openid',
            login_hint    => 'nobody',
        }
    );

    $res = $op->_post(
        "/oauth2/bc-authorize",
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
    );
    expectReject( $res, 400, 'unknown_user_id' );
    is( scalar(@ciba_notifications), 0, 'the channel is not called' );
};

subtest "CIBA login_hint rejected by userControl" => sub {

    # 'd*who' would match the demo account added above before the fix; the
    # others are LDAP filter metacharacter payloads. All must be refused
    # before any backend lookup, so the channel is never called (GHSA-gjp9).
    for my $hint ( 'd*who', 'dwho)(cn=D*', '*' ) {
        @ciba_notifications = ();
        my $query = buildForm( {
                client_id     => 'rpid',
                client_secret => 'rpsecret',
                scope         => 'openid',
                login_hint    => $hint,
            }
        );
        my $r = $op->_post(
            "/oauth2/bc-authorize",
            IO::String->new($query),
            accept => 'application/json',
            length => length($query),
        );
        expectReject( $r, 400, 'unknown_user_id' );
        is( scalar(@ciba_notifications),
            0, "login_hint '$hint': no backend lookup, channel not called" );
    }
};

subtest "CIBA invalid id_token_hint and login_hint_token" => sub {
    for my $param (qw(id_token_hint login_hint_token)) {
        @ciba_notifications = ();

        my $jwt = join '.',
          map { MIME::Base64::encode_base64url($_) } '{"alg":"RS256"}',
          '{"sub":"dwho"}', 'sig';
        my $query = buildForm( {
                client_id     => 'rpid',
                client_secret => 'rpsecret',
                scope         => 'openid',
                $param        => $jwt,
            }
        );

        $res = $op->_post(
            "/oauth2/bc-authorize",
            IO::String->new($query),
            accept => 'application/json',
            length => length($query),
        );
        is( $res->[0], 400, "$param refused" );
        ok( !from_json( $res->[2]->[0] )->{auth_req_id}, 'no auth_req_id' );
        is( scalar(@ciba_notifications), 0, "$param: no notification" );
    }

    # A client sharing an HS secret could forge an HS-signed ID token, so it
    # cannot prove that this OP issued it.
    @ciba_notifications = ();
    my $hs_jwt = encode_jwt(
        payload => '{"sub":"dwho"}',
        alg     => 'HS256',
        key     => 'rpsecret',
    );
    my $query = buildForm( {
            client_id     => 'rpid',
            client_secret => 'rpsecret',
            scope         => 'openid',
            id_token_hint => $hs_jwt,
        }
    );

    $res = $op->_post(
        "/oauth2/bc-authorize",
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
    );
    is( $res->[0], 400, 'HS-signed id_token_hint refused' );
    ok( !from_json( $res->[2]->[0] )->{auth_req_id}, 'no auth_req_id' );
    is( scalar(@ciba_notifications), 0, 'HS-signed hint: no notification' );
};

subtest "CIBA valid id_token_hint" => sub {
    @ciba_notifications = ();

    my $id   = login( $op, 'dwho' );
    my $code = codeAuthorize(
        $op, $id,
        {
            response_type => 'code',
            scope         => 'openid',
            client_id     => 'rpid',
            state         => 's',
            redirect_uri  => 'http://rp.com/',
        }
    );
    my $tokens = expectJSON(
        codeGrantWithSecret( $op, 'rpid', 'rpsecret', $code, 'http://rp.com/' )
    );
    my $hint = $tokens->{id_token};
    ok( $hint, 'got an ID token to use as hint' );

    my $query = buildForm( {
            client_id     => 'rpid',
            client_secret => 'rpsecret',
            scope         => 'openid',
            id_token_hint => $hint,
        }
    );

    $res = $op->_post(
        "/oauth2/bc-authorize",
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
    );
    my $payload = expectJSON($res);

    ok( $payload->{auth_req_id}, 'valid id_token_hint accepted' );
    is( scalar(@ciba_notifications), 1, 'notification sent' );
    is( $ciba_notifications[0]->{user},
        'dwho', 'notification names the backend user' );
};

subtest "CIBA id_token_hint with a non-login sub is refused" => sub {
    @ciba_notifications = ();

    my $id   = login( $op, 'dwho' );
    my $code = codeAuthorize(
        $op, $id,
        {
            response_type => 'code',
            scope         => 'openid',
            client_id     => 'rpid_mail',
            state         => 's',
            redirect_uri  => 'http://rp.com/',
        }
    );
    my $tokens = expectJSON(
        codeGrantWithSecret(
            $op, 'rpid_mail', 'rpsecret_mail', $code, 'http://rp.com/'
        )
    );
    my $hint = $tokens->{id_token};
    ok( $hint, 'got an ID token with a mail sub' );

    my $query = buildForm( {
            client_id     => 'rpid_mail',
            client_secret => 'rpsecret_mail',
            scope         => 'openid',
            id_token_hint => $hint,
        }
    );

    $res = $op->_post(
        "/oauth2/bc-authorize",
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
    );
    expectReject( $res, 400, 'invalid_request' );
    is( scalar(@ciba_notifications), 0, 'the channel is not called' );
};

subtest "CIBA session keeps the backend whatToTrace attribute" => sub {
    my $plugin =
      $op->p->loadedModules->{'Lemonldap::NG::Portal::Plugins::OIDCCIBA'};
    my $conf = $plugin->conf;
    local $conf->{whatToTrace} = 'mail';

    my $sid = $plugin->_createUserSessionForCiba(
        undef,
        {
            user      => 'dwho',
            rp        => 'rp',
            scope     => 'openid',
            user_info => {
                mail => 'dwho@badwolf.org',
                uid  => 'dwho',
            },
        }
    );
    ok( $sid, 'session created' );
    my $session = $op->p->getApacheSession( $sid, kind => 'SSO' )->data;
    is( $session->{mail}, 'dwho@badwolf.org',
        'the backend whatToTrace attribute is kept' );
    is( $session->{_user}, 'dwho', 'the login is kept in _user' );
};

subtest "CIBA token endpoint - pending" => sub {
    my $auth_req_id = $ENV{CIBA_AUTH_REQ_ID};
    ok( $auth_req_id, "Have auth_req_id from previous test" );

    my $query = buildForm( {
            client_id     => 'rpid',
            client_secret => 'rpsecret',
            grant_type    => 'urn:openid:params:grant-type:ciba',
            auth_req_id   => $auth_req_id,
        }
    );

    $res = $op->_post(
        "/oauth2/token",
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
    );
    expectReject( $res, 400, "authorization_pending" );

    # Poll again immediately - should get slow_down
    $res = $op->_post(
        "/oauth2/token",
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
    );
    expectReject( $res, 400, "slow_down" );
};

subtest "CIBA callback - approve" => sub {
    my $auth_req_id = $ENV{CIBA_AUTH_REQ_ID};
    ok( $auth_req_id, "Have auth_req_id from previous test" );

    my $callback_body = to_json( {
            auth_req_id => $auth_req_id,
            status      => 'approved',
            sub         => 'dwho',
        }
    );

    $res = $op->_post(
        "/oauth2/ciba-callback",
        IO::String->new($callback_body),
        accept => 'application/json',
        length => length($callback_body),
        type   => 'application/json',
        custom => {
            HTTP_AUTHORIZATION => "Bearer callback_secret",
        },
    );
    my $payload = expectJSON($res);
    is( $payload->{status}, 'ok', "Callback accepted" );
};

subtest "CIBA token endpoint - success" => sub {
    my $auth_req_id = $ENV{CIBA_AUTH_REQ_ID};
    ok( $auth_req_id, "Have auth_req_id from previous test" );

    my $query = buildForm( {
            client_id     => 'rpid',
            client_secret => 'rpsecret',
            grant_type    => 'urn:openid:params:grant-type:ciba',
            auth_req_id   => $auth_req_id,
        }
    );

    $res = $op->_post(
        "/oauth2/token",
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
    );
    my $payload = expectJSON($res);

    ok( $payload->{access_token}, "Got access_token" );
    ok( $payload->{id_token},     "Got id_token" );
    is( $payload->{token_type}, 'Bearer', "Token type is Bearer" );
    ok( $payload->{expires_in}, "Got expires_in" );

    # Verify ID token
    my $id_token_payload = getJWTPayload( $payload->{id_token} );
    is( $id_token_payload->{sub}, 'dwho', "ID token sub is dwho" );

    # The session must carry the attributes resolved from the backend
    my $userinfo = expectJSON( getUserinfo( $op, $payload->{access_token} ) );
    is( $userinfo->{email}, 'dwho@badwolf.org',
        'userinfo has the backend email attribute' );
    is( $userinfo->{name}, 'Doctor Who',
        'userinfo has the backend name attribute' );
};

subtest "CIBA callback - unauthorized" => sub {

    # First create a new CIBA request
    my $query = buildForm( {
            client_id     => 'rpid',
            client_secret => 'rpsecret',
            scope         => 'openid',
            login_hint    => 'dwho',
        }
    );

    $res = $op->_post(
        "/oauth2/bc-authorize",
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
    );
    my $payload      = expectJSON($res);
    my $auth_req_id2 = $payload->{auth_req_id};

    # Try callback without authorization
    my $callback_body = to_json( {
            auth_req_id => $auth_req_id2,
            status      => 'approved',
        }
    );

    $res = $op->_post(
        "/oauth2/ciba-callback",
        IO::String->new($callback_body),
        accept => 'application/json',
        length => length($callback_body),
        type   => 'application/json',
    );
    expectReject( $res, 401, "unauthorized" );

    # Try callback with wrong secret
    $res = $op->_post(
        "/oauth2/ciba-callback",
        IO::String->new($callback_body),
        accept => 'application/json',
        length => length($callback_body),
        type   => 'application/json',
        custom => {
            HTTP_AUTHORIZATION => "Bearer wrong_secret",
        },
    );
    expectReject( $res, 401, "unauthorized" );
};

subtest "CIBA callback - deny" => sub {

    # Create a new CIBA request
    my $query = buildForm( {
            client_id     => 'rpid',
            client_secret => 'rpsecret',
            scope         => 'openid',
            login_hint    => 'dwho',
        }
    );

    $res = $op->_post(
        "/oauth2/bc-authorize",
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
    );
    my $payload     = expectJSON($res);
    my $auth_req_id = $payload->{auth_req_id};

    my $callback_body = to_json( {
            auth_req_id => $auth_req_id,
            status      => 'denied',
        }
    );

    $res = $op->_post(
        "/oauth2/ciba-callback",
        IO::String->new($callback_body),
        accept => 'application/json',
        length => length($callback_body),
        type   => 'application/json',
        custom => {
            HTTP_AUTHORIZATION => "Bearer callback_secret",
        },
    );
    my $cb_payload = expectJSON($res);
    is( $cb_payload->{status}, 'ok', "Callback accepted" );

    $query = buildForm( {
            client_id     => 'rpid',
            client_secret => 'rpsecret',
            grant_type    => 'urn:openid:params:grant-type:ciba',
            auth_req_id   => $auth_req_id,
        }
    );

    $res = $op->_post(
        "/oauth2/token",
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
    );
    expectReject( $res, 400, "access_denied" );
};

subtest "CIBA with wrong RP" => sub {

    my $query = buildForm( {
            client_id     => 'rpid',
            client_secret => 'rpsecret',
            scope         => 'openid',
            login_hint    => 'dwho',
        }
    );

    $res = $op->_post(
        "/oauth2/bc-authorize",
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
    );
    my $payload     = expectJSON($res);
    my $auth_req_id = $payload->{auth_req_id};

    # Approve it
    my $callback_body = to_json( {
            auth_req_id => $auth_req_id,
            status      => 'approved',
            sub         => 'dwho',
        }
    );

    $res = $op->_post(
        "/oauth2/ciba-callback",
        IO::String->new($callback_body),
        accept => 'application/json',
        length => length($callback_body),
        type   => 'application/json',
        custom => {
            HTTP_AUTHORIZATION => "Bearer callback_secret",
        },
    );
    expectJSON($res);

    # Try to get token with different RP - should fail
    $query = buildForm( {
            client_id     => 'rpid2',
            client_secret => 'rpsecret2',
            grant_type    => 'urn:openid:params:grant-type:ciba',
            auth_req_id   => $auth_req_id,
        }
    );

    $res = $op->_post(
        "/oauth2/token",
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
    );
    expectReject( $res, 400, "invalid_grant" );
};

subtest "CIBA with invalid auth_req_id" => sub {
    my $query = buildForm( {
            client_id     => 'rpid',
            client_secret => 'rpsecret',
            grant_type    => 'urn:openid:params:grant-type:ciba',
            auth_req_id   => 'invalid_auth_req_id_12345',
        }
    );

    $res = $op->_post(
        "/oauth2/token",
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
    );
    expectReject( $res, 400, "invalid_grant" );
};

subtest "CIBA direct authentication" => sub {

    # First, log in the user
    $res = $op->_post(
        '/',
        IO::String->new('user=dwho&password=dwho'),
        length => 23,
        accept => 'text/html',
    );
    my $id = expectCookie($res);

    # CIBA request with login_hint matching authenticated user
    my $query = buildForm( {
            client_id     => 'rpid',
            client_secret => 'rpsecret',
            scope         => 'openid profile',
            login_hint    => 'dwho',
        }
    );

    $res = $op->_post(
        "/oauth2/bc-authorize",
        IO::String->new($query),
        cookie => "lemonldap=$id",
        accept => 'application/json',
        length => length($query),
    );
    my $payload = expectJSON($res);

    # Should get tokens directly, not auth_req_id
    ok( $payload->{access_token}, "Got access_token directly" );
    ok( $payload->{id_token},     "Got id_token directly" );
    is( $payload->{token_type}, 'Bearer', "Token type is Bearer" );

    # Verify ID token
    my $id_token_payload = getJWTPayload( $payload->{id_token} );
    is( $id_token_payload->{sub}, 'dwho', "ID token sub is dwho" );

    # Logout
    $op->_get( '/', cookie => "lemonldap=$id", query => 'logout' );
};

subtest "CIBA mismatched login_hint" => sub {
    @ciba_notifications = ();    # Reset notifications

    # Log in as dwho
    $res = $op->_post(
        '/',
        IO::String->new('user=dwho&password=dwho'),
        length => 23,
        accept => 'text/html',
    );
    my $id = expectCookie($res);

    # CIBA request with different login_hint
    my $query = buildForm( {
            client_id     => 'rpid',
            client_secret => 'rpsecret',
            scope         => 'openid',
            login_hint    => 'rtyler',     # Different user
        }
    );

    $res = $op->_post(
        "/oauth2/bc-authorize",
        IO::String->new($query),
        cookie => "lemonldap=$id",
        accept => 'application/json',
        length => length($query),
    );
    ok( $res->[0] == 403, 'Reject: not the same user' );

    # Logout
    $op->_get( '/', cookie => "lemonldap=$id", query => 'logout' );
};

subtest "CIBA ping mode" => sub {
    @ciba_notifications = ();    # Reset notifications
    @ping_notifications = ();    # Reset ping notifications

    my $query = buildForm( {
            client_id                 => 'rpid_ping',
            client_secret             => 'rpsecret_ping',
            scope                     => 'openid profile',
            login_hint                => 'dwho',
            client_notification_token => 'my_token_12345',
        }
    );

    $res = $op->_post(
        "/oauth2/bc-authorize",
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
    );
    my $payload = expectJSON($res);

    ok( $payload->{auth_req_id}, "Got auth_req_id" );
    my $auth_req_id = $payload->{auth_req_id};

    is( scalar(@ciba_notifications), 1, "Notification sent" );

    my $callback = to_json( {
            auth_req_id => $auth_req_id,
            status      => 'approved',
            sub         => 'dwho',
        }
    );

    $res = $op->_post(
        "/oauth2/ciba-callback",
        IO::String->new($callback),
        accept => 'application/json',
        length => length($callback),
        type   => 'application/json',
        custom => { HTTP_AUTHORIZATION => 'Bearer callback_secret' },
    );
    expectOK($res);

    is( scalar(@ping_notifications), 1, "Ping notification sent to RP" );
    is( $ping_notifications[0]->{auth_req_id},
        $auth_req_id, "Ping contains auth_req_id" );

    $query = buildForm( {
            client_id     => 'rpid_ping',
            client_secret => 'rpsecret_ping',
            grant_type    => 'urn:openid:params:grant-type:ciba',
            auth_req_id   => $auth_req_id,
        }
    );

    $res = $op->_post(
        "/oauth2/token",
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
    );
    $payload = expectJSON($res);

    ok( $payload->{access_token}, "Got access_token" );
    ok( $payload->{id_token},     "Got id_token" );
};

subtest "CIBA ping mode without token" => sub {
    @ciba_notifications = ();

    my $query = buildForm( {
            client_id     => 'rpid_ping',
            client_secret => 'rpsecret_ping',
            scope         => 'openid',
            login_hint    => 'dwho',

            # Missing client_notification_token
        }
    );

    $res = $op->_post(
        "/oauth2/bc-authorize",
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
    );
    expectReject( $res, 400, 'invalid_request' );
};

subtest "CIBA callback: an invalid body" => sub {
    for my $body ( '[1,2]', '"abc"' ) {
        my $res = $op->_post(
            '/oauth2/ciba-callback',
            IO::String->new($body),
            accept => 'application/json',
            type   => 'application/json',
            length => length($body),
            custom => { HTTP_AUTHORIZATION => 'Bearer callback_secret' },
        );
        expectReject( $res, 400, 'invalid_request' );
    }

    my $body = to_json( { auth_req_id => [1], status => 'approved' } );
    my $res  = $op->_post(
        '/oauth2/ciba-callback',
        IO::String->new($body),
        accept => 'application/json',
        type   => 'application/json',
        length => length($body),
        custom => { HTTP_AUTHORIZATION => 'Bearer callback_secret' },
    );
    expectReject( $res, 400, 'invalid_request' );
};

subtest "CIBA: a hint whose payload is not an object" => sub {
    for my $param (qw(login_hint_token id_token_hint)) {
        my $query = buildForm( {
                client_id     => 'rpid',
                client_secret => 'rpsecret',
                scope         => 'openid',
                $param        => 'eyJhbGciOiJub25lIn0.WzEsMl0.c2ln',
        } );
        my $res = eval {
            $op->_post(
                '/oauth2/bc-authorize',
                IO::String->new($query),
                accept => 'application/json',
                length => length($query),
            );
        };
        is( $@, '', "no die for $param" );
        expectReject( $res, 400, 'invalid_request' );
    }
};

subtest "CIBA callback: auth_time is validated" => sub {
    my @cases = (
        { sent => 'abc',       expect => undef },
        { sent => [1],         expect => undef },
        { sent => time - 100,  expect => time - 100 },
        { sent => time + 3600, expect => undef },
    );

    for my $case (@cases) {
        my $query = buildForm( {
                client_id     => 'rpid',
                client_secret => 'rpsecret',
                scope         => 'openid',
                login_hint    => 'dwho',
        } );
        my $res = $op->_post(
            '/oauth2/bc-authorize',
            IO::String->new($query),
            accept => 'application/json',
            length => length($query),
        );
        my $auth_req_id = expectJSON($res)->{auth_req_id};
        ok( $auth_req_id, 'Got auth_req_id' );

        my $callback = to_json( {
                auth_req_id => $auth_req_id,
                status      => 'approved',
                auth_time   => $case->{sent},
        } );
        $res = $op->_post(
            '/oauth2/ciba-callback',
            IO::String->new($callback),
            accept => 'application/json',
            length => length($callback),
            type   => 'application/json',
            custom => { HTTP_AUTHORIZATION => 'Bearer callback_secret' },
        );
        expectOK($res);

        my $token_query = buildForm( {
                client_id     => 'rpid',
                client_secret => 'rpsecret',
                grant_type    => 'urn:openid:params:grant-type:ciba',
                auth_req_id   => $auth_req_id,
        } );
        $res = $op->_post(
            '/oauth2/token',
            IO::String->new($token_query),
            accept => 'application/json',
            length => length($token_query),
        );
        my $tokens = expectJSON($res);
        ok( $tokens->{id_token}, 'Got id_token' );
        my $claims = getJWTPayload( $tokens->{id_token} );
        like( $claims->{auth_time}, qr/^\d+$/, 'auth_time is numeric' );
        if ( defined $case->{expect} ) {
            is( $claims->{auth_time}, $case->{expect},
                'a valid auth_time is kept' );
        }
        else {
            ok( $claims->{auth_time} <= time + 60,
                'an invalid auth_time is replaced by now' );
        }
    }
};

subtest "CIBA: near-matches of the openid scope" => sub {
    for my $scope ( '-openid', 'my-openid', 'openid-x' ) {
        my $query = buildForm( {
                client_id     => 'rpid',
                client_secret => 'rpsecret',
                scope         => $scope,
                login_hint    => 'dwho',
        } );
        my $res = $op->_post(
            '/oauth2/bc-authorize',
            IO::String->new($query),
            accept => 'application/json',
            length => length($query),
        );
        expectReject( $res, 400, 'invalid_scope' );
    }
};

subtest "CIBA: the RP access rule is evaluated on the poll path" => sub {
    my $query = buildForm( {
            client_id     => 'rpid_ruled',
            client_secret => 'rpsecret_ruled',
            scope         => 'openid',
            login_hint    => 'rtyler',
    } );
    $res = $op->_post(
        '/oauth2/bc-authorize',
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
    );
    expectReject( $res, 403, 'access_denied' );

    # dwho is allowed by the rule: the negative case above is not a blanket
    # refusal.
    $query = buildForm( {
            client_id     => 'rpid_ruled',
            client_secret => 'rpsecret_ruled',
            scope         => 'openid',
            login_hint    => 'dwho',
    } );
    $res = $op->_post(
        '/oauth2/bc-authorize',
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
    );
    my $payload = expectJSON($res);
    ok( $payload->{auth_req_id}, 'an allowed user gets an auth_req_id' );
    $ENV{CIBA_RULED_AUTH_REQ_ID} = $payload->{auth_req_id};
};

subtest "CIBA: the RP rule is re-checked at issuance" => sub {
    my $auth_req_id = $ENV{CIBA_RULED_AUTH_REQ_ID};
    ok( $auth_req_id, 'Have auth_req_id from the previous test' );

    my $callback_body = to_json( {
            auth_req_id => $auth_req_id,
            status      => 'approved',
    } );
    $res = $op->_post(
        '/oauth2/ciba-callback',
        IO::String->new($callback_body),
        accept => 'application/json',
        length => length($callback_body),
        type   => 'application/json',
        custom => { HTTP_AUTHORIZATION => 'Bearer callback_secret' },
    );
    expectJSON($res);

    # Deny at issuance, as a configuration change would.
    my $oidc =
      $op->p->loadedModules
      ->{'Lemonldap::NG::Portal::Issuer::OpenIDConnect'};
    my $saved = $oidc->rpRules->{rp_ruled};
    $oidc->rpRules->{rp_ruled} = sub { 0 };

    my $query = buildForm( {
            client_id     => 'rpid_ruled',
            client_secret => 'rpsecret_ruled',
            grant_type    => 'urn:openid:params:grant-type:ciba',
            auth_req_id   => $auth_req_id,
    } );
    $res = $op->_post(
        '/oauth2/token',
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
    );
    expectReject( $res, 400, 'access_denied' );

    # The CIBA session is deleted, so a second poll cannot succeed.
    $res = $op->_post(
        '/oauth2/token',
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
    );
    expectReject( $res, 400, 'invalid_grant' );

    $oidc->rpRules->{rp_ruled} = $saved;
};

subtest "CIBA: the RP access rule is evaluated on the direct path" => sub {
    my $id = $op->login('rtyler');

    my $query = buildForm( {
            client_id     => 'rpid_ruled',
            client_secret => 'rpsecret_ruled',
            scope         => 'openid',
            login_hint    => 'rtyler',
    } );
    $res = $op->_post(
        '/oauth2/bc-authorize',
        IO::String->new($query),
        cookie => "lemonldap=$id",
        accept => 'application/json',
        length => length($query),
    );
    expectReject( $res, 403, 'access_denied' );

    $op->_get( '/', cookie => "lemonldap=$id", query => 'logout' );
};

subtest "CIBA: a scope refused by a rule is not granted on the direct path" =>
  sub {
    my $id = $op->login('dwho');

    my $query = buildForm( {
            client_id     => 'rpid_scope',
            client_secret => 'rpsecret_scope',
            scope         => 'openid never',
            login_hint    => 'dwho',
    } );
    $res = $op->_post(
        '/oauth2/bc-authorize',
        IO::String->new($query),
        cookie => "lemonldap=$id",
        accept => 'application/json',
        length => length($query),
    );
    my $payload = expectJSON($res);
    ok( $payload->{access_token}, 'Got access_token directly' );

    my $at =
      $op->p->loadedModules
      ->{'Lemonldap::NG::Portal::Issuer::OpenIDConnect'}
      ->getAccessToken( $payload->{access_token} );
    unlike( $at->data->{scope}, qr/\bnever\b/,
        'the refused scope is not in the access token' );

    $op->_get( '/', cookie => "lemonldap=$id", query => 'logout' );
  };

subtest "CIBA: a scope refused by a rule is not granted" => sub {
    my $query = buildForm( {
            client_id     => 'rpid_scope',
            client_secret => 'rpsecret_scope',
            scope         => 'openid never',
            login_hint    => 'dwho',
    } );
    $res = $op->_post(
        '/oauth2/bc-authorize',
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
    );
    my $payload    = expectJSON($res);
    my $auth_req_id = $payload->{auth_req_id};
    ok( $auth_req_id, 'Got auth_req_id' );

    my $callback_body = to_json( {
            auth_req_id => $auth_req_id,
            status      => 'approved',
    } );
    $res = $op->_post(
        '/oauth2/ciba-callback',
        IO::String->new($callback_body),
        accept => 'application/json',
        length => length($callback_body),
        type   => 'application/json',
        custom => { HTTP_AUTHORIZATION => 'Bearer callback_secret' },
    );
    expectJSON($res);

    $query = buildForm( {
            client_id     => 'rpid_scope',
            client_secret => 'rpsecret_scope',
            grant_type    => 'urn:openid:params:grant-type:ciba',
            auth_req_id   => $auth_req_id,
    } );
    $res = $op->_post(
        '/oauth2/token',
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
    );
    my $tokens = expectJSON($res);
    ok( $tokens->{access_token}, 'Got access_token' );

    my $at =
      $op->p->loadedModules
      ->{'Lemonldap::NG::Portal::Issuer::OpenIDConnect'}
      ->getAccessToken( $tokens->{access_token} );
    unlike( $at->data->{scope}, qr/\bnever\b/,
        'the refused scope is not in the access token' );
};

subtest "CIBA: a public client is refused" => sub {
    my $query = buildForm( {
            client_id  => 'rpid_public',
            scope      => 'openid',
            login_hint => 'dwho',
    } );
    $res = $op->_post(
        '/oauth2/bc-authorize',
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
    );
    expectReject( $res, 400, 'unauthorized_client' );
};

# Authentication level required by the RP
sub bcAuthorize {
    my ( $client, %opts ) = @_;
    my $params = delete $opts{params} || {};
    my $query  = buildForm( {
            client_id     => "rpid$client",
            client_secret => "rpsecret$client",
            scope         => 'openid',
            login_hint    => 'dwho',
            %$params,
    } );
    return $op->_post(
        '/oauth2/bc-authorize',
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
        %opts,
    );
}

sub approve {
    my ( $auth_req_id, %extra ) = @_;
    my $body =
      to_json( { auth_req_id => $auth_req_id, status => 'approved', %extra } );
    expectJSON(
        $op->_post(
            '/oauth2/ciba-callback',
            IO::String->new($body),
            accept => 'application/json',
            type   => 'application/json',
            length => length($body),
            custom => { HTTP_AUTHORIZATION => 'Bearer callback_secret' },
        )
    );
}

sub cibaGrant {
    my ( $client, $auth_req_id, %params ) = @_;
    my $query = buildForm( {
            client_id     => "rpid$client",
            client_secret => "rpsecret$client",
            grant_type    => 'urn:openid:params:grant-type:ciba',
            auth_req_id   => $auth_req_id,
            %params,
    } );
    return $op->_post(
        '/oauth2/token',
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
    );
}

sub cibaConf {
    return $op->p->loadedModules
      ->{'Lemonldap::NG::Portal::Plugins::OIDCCIBA'}->conf;
}

sub levelRules {
    return $op->p->loadedModules
      ->{'Lemonldap::NG::Portal::Issuer::OpenIDConnect'}->rpLevelRules;
}

sub userSessionId {
    my ($auth_req_id) = @_;
    return $op->p->loadedModules
      ->{'Lemonldap::NG::Portal::Plugins::OIDCCIBA'}
      ->_getCibaSession($auth_req_id)->{user_session_id};
}

sub expectLevelRefusal {
    my ( $auth_req_id, $client, %params ) = @_;
    $client //= '_mfa';
    my $sid = userSessionId($auth_req_id);
    ok( $sid, 'a user session exists' );
    expectReject( cibaGrant( $client, $auth_req_id, %params ),
        400, 'access_denied' );
    ok( !$op->p->getApacheSession( $sid, kind => 'SSO' ),
        'the user session is removed' );
    expectReject( cibaGrant( $client, $auth_req_id ), 400, 'invalid_grant' );
}

subtest "CIBA authentication level: direct path" => sub {
    my $id = $op->login('dwho');

    $res = bcAuthorize( '_mfa', cookie => "lemonldap=$id" );
    expectReject( $res, 403, 'access_denied' );

    # The Demo session is worth level 1
    my $tokens =
      expectJSON( bcAuthorize( '_low', cookie => "lemonldap=$id" ) );
    ok( $tokens->{access_token}, 'sufficient level: access_token' );
    is( getJWTPayload( $tokens->{id_token} )->{acr},
        'loa-1', 'acr is the session level' );

    $op->_get( '/', cookie => "lemonldap=$id", query => 'logout' );
};

subtest "CIBA authentication level: channel level unset or too low" => sub {
    for my $level ( undef, 2 ) {
        local cibaConf()->{oidcServiceCibaAuthnLevel} = $level;
        @ciba_notifications = ();
        expectReject( bcAuthorize('_mfa'), 403, 'access_denied' );
        is( scalar(@ciba_notifications), 0, 'the device is not notified' );
    }
};

subtest "CIBA authentication level: sufficient channel level" => sub {
    local cibaConf()->{oidcServiceCibaAuthnLevel} = 3;
    @ciba_notifications = ();

    my $auth_req_id = expectJSON( bcAuthorize('_mfa') )->{auth_req_id};
    ok( $auth_req_id, 'Got auth_req_id' );
    is( scalar(@ciba_notifications), 1, 'the device is notified' );
    approve($auth_req_id);

    my $session =
      $op->p->getApacheSession( userSessionId($auth_req_id), kind => 'SSO' );
    is( $session->data->{authenticationLevel}, 3, 'level is in the session' );

    my $tokens = expectJSON( cibaGrant( '_mfa', $auth_req_id ) );
    ok( $tokens->{access_token}, 'Got access_token' );
    is( getJWTPayload( $tokens->{id_token} )->{acr},
        'loa-3', 'acr is the channel level' );
};

subtest "CIBA authentication level: the access rule sees it" => sub {
    expectReject( bcAuthorize('_level_rule'), 403, 'access_denied' );

    local cibaConf()->{oidcServiceCibaAuthnLevel} = 3;
    ok( expectJSON( bcAuthorize('_level_rule') )->{auth_req_id},
        'the rule is satisfied by the channel level' );
};

subtest "CIBA authentication level: requirement raised before issuance" =>
  sub {
    local cibaConf()->{oidcServiceCibaAuthnLevel} = 3;
    my $auth_req_id = expectJSON( bcAuthorize('_mfa') )->{auth_req_id};
    approve($auth_req_id);

    local levelRules()->{rp_mfa} = sub { 4 };
    expectLevelRefusal($auth_req_id);
  };

subtest "CIBA authentication level: channel level lowered before approval" =>
  sub {
    local cibaConf()->{oidcServiceCibaAuthnLevel} = 3;
    my $auth_req_id = expectJSON( bcAuthorize('_mfa') )->{auth_req_id};

    cibaConf()->{oidcServiceCibaAuthnLevel} = 1;
    approve($auth_req_id);
    expectLevelRefusal($auth_req_id);
  };

subtest "CIBA authentication level: the callback cannot choose it" => sub {
    local cibaConf()->{oidcServiceCibaAuthnLevel} = 3;
    my $auth_req_id = expectJSON( bcAuthorize('_mfa') )->{auth_req_id};
    approve(
        $auth_req_id,
        authenticationLevel => 5,
        acr                 => 'loa-5'
    );

    local levelRules()->{rp_mfa} = sub { 4 };
    expectLevelRefusal($auth_req_id);
};

subtest "CIBA authentication level: RP without required level" => sub {
    my $auth_req_id = expectJSON( bcAuthorize('') )->{auth_req_id};
    approve($auth_req_id);
    my $tokens = expectJSON( cibaGrant( '', $auth_req_id ) );
    is( getJWTPayload( $tokens->{id_token} )->{acr},
        'loa-0', 'acr is unchanged with the parameter unset' );
};

# acr_values raises the required level
subtest "CIBA acr_values: direct path" => sub {
    my $id  = $op->login('dwho');    # Demo session: level 1
    my $try = sub {
        my ( $client, $acr ) = @_;
        return bcAuthorize(
            $client,
            cookie => "lemonldap=$id",
            params => { acr_values => $acr },
        );
    };

    # RP without a required level, then RP requiring level 1
    for my $client ( '', '_low' ) {
        ok( expectJSON( $try->( $client, 'loa-1' ) )->{access_token},
            "rp$client: loa-1 accepted" );
        expectReject( $try->( $client, 'loa-3' ), 403, 'access_denied' );
        ok( expectJSON( $try->( $client, 'foo' ) )->{access_token},
            "rp$client: unknown acr ignored" );
        ok( expectJSON( $try->( $client, 'loa-1 loa-3' ) )->{access_token},
            "rp$client: the first value is used" );
        expectReject( $try->( $client, 'foo loa-3 loa-1' ),
            403, 'access_denied' );
    }

    # A lower acr does not lower the requirement of the RP
    expectReject( $try->( '_mfa', 'loa-1' ), 403, 'access_denied' );

    $op->_get( '/', cookie => "lemonldap=$id", query => 'logout' );
};

subtest "CIBA acr_values: external channel" => sub {
    @ciba_notifications = ();
    expectReject( bcAuthorize( '', params => { acr_values => 'loa-1' } ),
        403, 'access_denied' );
    is( scalar(@ciba_notifications), 0, 'the channel is not called' );
    ok(
        expectJSON( bcAuthorize( '', params => { acr_values => 'foo' } ) )
          ->{auth_req_id},
        'unknown acr ignored'
    );

    local cibaConf()->{oidcServiceCibaAuthnLevel} = 3;
    @ciba_notifications = ();
    expectReject( bcAuthorize( '', params => { acr_values => 'loa-4' } ),
        403, 'access_denied' );
    is( scalar(@ciba_notifications), 0, 'the channel is not called' );

    my $auth_req_id =
      expectJSON( bcAuthorize( '', params => { acr_values => 'loa-3' } ) )
      ->{auth_req_id};
    ok( $auth_req_id, 'sufficient channel level: accepted' );
    is( scalar(@ciba_notifications), 1, 'the channel is called' );
    approve($auth_req_id);
    ok( expectJSON( cibaGrant( '', $auth_req_id ) )->{access_token},
        'Got access_token' );
};

subtest "CIBA acr_values: re-checked at issuance" => sub {
    local cibaConf()->{oidcServiceCibaAuthnLevel} = 3;
    my $auth_req_id =
      expectJSON( bcAuthorize( '', params => { acr_values => 'loa-2' } ) )
      ->{auth_req_id};
    cibaConf()->{oidcServiceCibaAuthnLevel} = 1;
    approve($auth_req_id);

    # The acr_values of the token request cannot weaken the stored one
    expectLevelRefusal( $auth_req_id, '', acr_values => 'loa-1' );
};

# Issuer-wide rule (issuerDBOpenIDConnectRule)
sub issuer {
    return $op->p->loadedModules
      ->{'Lemonldap::NG::Portal::Issuer::OpenIDConnect'};
}

sub compileRule {
    my ($rule) = @_;
    my $hd = $op->p->HANDLER;
    return $hd->buildSub( $hd->substitute($rule) );
}

subtest "CIBA issuer rule: direct path" => sub {
    my $id = $op->login('dwho');
    {
        local issuer()->{rule} =
          compileRule('$uid eq "dwho" and $authenticationLevel > 1');
        expectReject( bcAuthorize( '', cookie => "lemonldap=$id" ),
            403, 'access_denied' );
    }
    {
        local issuer()->{rule} =
          compileRule('$uid eq "dwho" and $authenticationLevel == 1');
        ok(
            expectJSON( bcAuthorize( '', cookie => "lemonldap=$id" ) )
              ->{access_token},
            'allowed user accepted'
        );
    }
    {
        local issuer()->{rule} = undef;
        expectReject( bcAuthorize( '', cookie => "lemonldap=$id" ),
            403, 'access_denied' );
    }
    $op->_get( '/', cookie => "lemonldap=$id", query => 'logout' );
};

subtest "CIBA issuer rule: external channel" => sub {
    local issuer()->{rule} = compileRule('$uid ne "dwho"');
    @ciba_notifications = ();
    expectReject( bcAuthorize(''), 403, 'access_denied' );
    is( scalar(@ciba_notifications), 0, 'the channel is not called' );

    local issuer()->{rule} = compileRule('$uid eq "dwho"');
    ok( expectJSON( bcAuthorize('') )->{auth_req_id}, 'allowed user accepted' );
};

subtest "CIBA issuer rule: re-checked at issuance" => sub {
    my $auth_req_id = expectJSON( bcAuthorize('') )->{auth_req_id};
    approve($auth_req_id);
    local issuer()->{rule} = compileRule('$uid ne "dwho"');
    expectLevelRefusal( $auth_req_id, '' );
};

# Messages logged by $plugin during $code, by the core too with $all
sub logsOf {
    my ( $plugin, $code, $all ) = @_;
    my ( @logs, %saved );
    no strict 'refs';
    no warnings 'redefine';
    foreach my $class ( map { ref $_ } $plugin->logger, $plugin->userLogger ) {
        foreach my $level (qw(debug info notice warn error)) {
            my $name = "${class}::$level";
            next if exists $saved{$name};
            $saved{$name} = $class->can($level);
            *{$name} = sub {
                push @logs, $_[1] if $all or scalar(caller) eq ref $plugin;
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

subtest "CIBA logs: a login_hint does not forge lines" => sub {
    my $plugin =
      $op->p->loadedModules->{'Lemonldap::NG::Portal::Plugins::OIDCCIBA'};
    my $hint = { login_hint => "x\nforged" };
    local $plugin->conf->{userControl} = '';
    expectReject(
        expectOneLine(
            $plugin, 'login_hint', sub { bcAuthorize( '', params => $hint ) }
        ),
        400,
        'unknown_user_id'
    );
    my $id = login( $op, 'dwho' );
    expectReject(
        expectOneLine(
            $plugin,
            'direct route',
            sub {
                bcAuthorize( '', params => $hint, cookie => "lemonldap=$id" );
            }
        ),
        403,
        'invalid_request'
    );
};

subtest "CIBA logs: an auth_req_id does not forge lines" => sub {
    my $plugin =
      $op->p->loadedModules->{'Lemonldap::NG::Portal::Plugins::OIDCCIBA'};
    foreach my $id ( "x\nforged", "x\rforged", 'x forged' ) {
        my $body = JSON->new->utf8->encode(
            { auth_req_id => $id, status => 'approved' } );
        my %calls = (
            poll => sub {
                my $query = buildForm( {
                        grant_type    => 'urn:openid:params:grant-type:ciba',
                        client_id     => 'rpid',
                        client_secret => 'rpsecret',
                        auth_req_id   => $id,
                    }
                );
                return $op->_post(
                    '/oauth2/token', IO::String->new($query),
                    accept => 'application/json',
                    length => length($query),
                );
            },
            callback => sub {
                return $op->_post(
                    '/oauth2/ciba-callback',
                    IO::String->new($body),
                    accept => 'application/json',
                    type   => 'application/json',
                    length => length($body),
                    custom =>
                      { HTTP_AUTHORIZATION => 'Bearer callback_secret' },
                );
            },
        );
        foreach my $name ( sort keys %calls ) {

            # The core logs the ids that it does not find
            my ( $res, @logs ) = logsOf( $plugin, $calls{$name}, 1 );
            is( $res->[0], 400, "$name: refused" );
            ok( scalar( grep { /Session not found/ } @logs ),
                "$name: logs captured" );
            is_deeply( [ grep { /x.forged/s } @logs ],
                [], "$name: value not logged" );
        }
    }
};

subtest "CIBA logs do not disclose session ids nor auth_req_id" => sub {
    my ( @logs, $auth_req_id, $sid );
    my $plugin =
      $op->p->loadedModules->{'Lemonldap::NG::Portal::Plugins::OIDCCIBA'};
    my $missing = 'unknown_auth_req_id_0123456789';
    my $wide    = "unknown_\x{e9}\x{2603}";
    {
        no strict 'refs';
        no warnings 'redefine';
        my %classes =
          map { ( ref($_) => 1 ) } $plugin->logger, $plugin->userLogger;
        my @globs;
        for my $class ( keys %classes ) {
            push @globs, map { "${class}::$_" } qw(debug info notice warn error);
        }
        my %saved = map { ( $_ => \&{$_} ) } @globs;
        *{$_} = sub { push @logs, [ scalar(caller), $_[1] // '' ] }
          for @globs;

        eval {
            $auth_req_id = expectJSON( bcAuthorize('') )->{auth_req_id};
            approve($auth_req_id);
            $sid = userSessionId($auth_req_id);
            expectJSON( cibaGrant( '', $auth_req_id ) );

            for my $bad ( $missing, $wide ) {
                my $body = JSON->new->utf8->encode(
                    { auth_req_id => $bad, status => 'approved' } );
                expectReject(
                    $op->_post(
                        '/oauth2/ciba-callback',
                        IO::String->new($body),
                        accept => 'application/json',
                        type   => 'application/json',
                        length => length($body),
                        custom => {
                            HTTP_AUTHORIZATION => 'Bearer callback_secret'
                        },
                    ),
                    400,
                    'invalid_auth_req_id'
                );
            }
            {
                my $body = "auth_req_id=$missing";
                expectReject(
                    $op->_post(
                        '/oauth2/ciba-callback',
                        IO::String->new($body),
                        accept => 'application/json',
                        type   => 'application/json',
                        length => length($body),
                        custom => {
                            HTTP_AUTHORIZATION => 'Bearer callback_secret'
                        },
                    ),
                    400,
                    'invalid_request'
                );
            }
            expectReject( cibaGrant( '', $missing ), 400, 'invalid_grant' );
            expectReject( cibaGrant( '', 'unknown_%E2%98%83' ),
                400, 'invalid_grant' );
        };
        my $error = $@;
        *{$_} = $saved{$_} for @globs;
        die $error if $error;
    }

    my @own =
      map  { $_->[1] }
      grep { $_->[0] =~ /OIDCCIBA/ or $_->[1] =~ /^CIBA/ } @logs;
    ok( $sid && $auth_req_id, 'full flow done' );
    ok( scalar( grep { /Created user session for dwho \(RP rp\)/ } @own ),
        'logs captured' );
    is( scalar( grep { /Session not found/ } @own ),
        4, 'not-found requests logged' );
    for my $secret ( $sid, $auth_req_id, $missing, $wide ) {
        is_deeply( [ grep { index( $_, $secret ) >= 0 } @own ],
            [], 'identifier not logged' );
    }
    is_deeply( [ grep { /Invalid JSON body./ } @own ],
        [], 'the invalid body is not quoted' );
    note "core: $_->[0]: $_->[1]"
      for grep {
        my $m = $_->[1];
        $_->[0] !~ /OIDCCIBA/
          and grep { index( $m, $_ ) >= 0 } $sid, $auth_req_id, $missing
      } @logs;
};

clean_sessions();
done_testing();
