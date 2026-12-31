use warnings;
use strict;
use Test::More;
use IO::String;
use LWP::UserAgent;
use LWP::Protocol::PSGI;
use JSON qw(from_json to_json);

BEGIN {
    require 't/test-lib.pm';
    require 't/oidc-lib.pm';
}

my @notifications;

LWP::Protocol::PSGI->register(
    sub {
        my $req = Plack::Request->new(@_);
        if ( $req->uri =~ m#^http://ciba-channel/notify# ) {
            push @notifications, from_json( $req->content );
            return [ 200, [ 'Content-Type' => 'application/json' ], ['{}'] ];
        }
        return [ 404, [], ['Not found'] ];
    }
);

my $op = LLNG::Manager::Test->new( {
        ini => {
            logLevel                           => 'error',
            domain                             => 'op.com',
            portal                             => 'http://auth.op.com/',
            authentication                     => 'Choice',
            authChoiceParam                    => 'test',
            authChoiceModules                  => { demo => 'Demo;Demo;Demo' },
            userDB                             => 'Same',
            customPlugins                      => '::Plugins::OIDCCIBA',
            issuerDBOpenIDConnectActivation    => 1,
            oidcServiceCibaChoice              => 'demo',
            oidcServiceMetaDataCibaURI         => 'bc-authorize',
            oidcServiceMetaDataCibaCallbackURI => 'ciba-callback',
            oidcServiceCibaAuthenticationChannelUrl =>
              'http://ciba-channel/notify',
            oidcServiceCibaCallbackSecret => 'callback_secret',
            oidcRPMetaDataOptions         => {
                rp => {
                    oidcRPMetaDataOptionsDisplayName           => 'RP',
                    oidcRPMetaDataOptionsIDTokenExpiration     => 3600,
                    oidcRPMetaDataOptionsIDTokenSignAlg        => 'RS256',
                    oidcRPMetaDataOptionsClientID              => 'rpid',
                    oidcRPMetaDataOptionsClientSecret          => 'rpsecret',
                    oidcRPMetaDataOptionsUserIDAttr            => '',
                    oidcRPMetaDataOptionsAccessTokenExpiration => 3600,
                    oidcRPMetaDataOptionsBypassConsent         => 1,
                    oidcRPMetaDataOptionsAllowCIBA             => 1,
                    oidcRPMetaDataOptionsAllowOffline          => 1,
                    oidcRPMetaDataOptionsCIBAMode              => 'poll',
                },
            },
            oidcServicePrivateKeySig => oidc_key_op_private_sig(),
            oidcServicePublicKeySig  => oidc_cert_op_public_sig(),
        }
    }
);

my $query = buildForm( {
        client_id     => 'rpid',
        client_secret => 'rpsecret',
        scope         => 'openid offline_access',
        login_hint    => 'dwho',
    }
);
my $res = $op->_post(
    '/oauth2/bc-authorize',
    IO::String->new($query),
    accept => 'application/json',
    length => length($query),
);
my $payload = expectJSON($res);
ok( $payload->{auth_req_id}, 'user resolved with authentication = Choice' );
is( scalar @notifications, 1, 'the authentication channel is called' );

my $body =
  to_json( { auth_req_id => $payload->{auth_req_id}, status => 'approved' } );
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
$query = buildForm( {
        client_id     => 'rpid',
        client_secret => 'rpsecret',
        grant_type    => 'urn:openid:params:grant-type:ciba',
        auth_req_id   => $payload->{auth_req_id},
    }
);
my $tokens = expectJSON(
    $op->_post(
        '/oauth2/token',
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
    )
);
$query = buildForm( {
        client_id     => 'rpid',
        client_secret => 'rpsecret',
        grant_type    => 'refresh_token',
        refresh_token => $tokens->{refresh_token},
    }
);
$tokens = expectJSON(
    $op->_post(
        '/oauth2/token',
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
    )
);
ok( $tokens->{access_token},
    'an offline refresh finds the user with authentication = Choice' );

clean_sessions();
done_testing();
