use warnings;
use Test::More;
use strict;
use IO::String;
use LWP::UserAgent;
use LWP::Protocol::PSGI;
use JSON;
use Crypt::JWT qw(encode_jwt);

BEGIN {
    require 't/test-lib.pm';
    require 't/oidc-lib.pm';
}

# Once the client signed its request, the grant management parameters of the URL
# do not count and those of the client are not lost, whatever the plugins
# installed and their order. The pushed ones are in 35-OIDC-GrantManagement.t.

our $served;
my $fetched = 0;
LWP::Protocol::PSGI->register(
    sub {
        $fetched++;
        [ 200, [ 'Content-Type' => 'application/jwt' ], [$served] ];
    }
);

my %request = (
    response_type => 'code',
    client_id     => 'rp',
    scope         => 'openid',
    state         => 'x',
    redirect_uri  => 'http://rp.com/',
);

my ( $plugin, $jar, $par ) =
  map { "::Plugins::$_" } qw(OIDCGrantManagement OIDCJar OIDCPushedAuthRequest);

foreach my $plugins (
    [$plugin],
    [ $plugin, $jar ],
    [ $jar,    $plugin ],
    [ $plugin, $par ],
    [ $par,    $plugin ],
    [ $par,    $jar, $plugin ],
    [ $plugin, $jar, $par ],
  )
{
    my $name = join ', ', map { s/.*:://r } @$plugins;
    my $op   = op( join ', ', @$plugins );
    my $id   = login( $op, 'french' );

    # $claims: request object, %url: other parameters of the URL
    my $by;
    my $send = sub {
        my ( $claims, %url ) = @_;
        local $served = object(%$claims);
        $fetched = 0;
        my $res = authorize(
            $op, $id,
            {
                %request, %url,
                (
                    $by eq 'request'
                    ? ( request => $served )
                    : ( request_uri => 'http://request.uri/object' )
                )
            }
        );
        is( $fetched, 1, 'object fetched once' ) if $by eq 'request_uri';
        return $res;
    };

    foreach (qw(request request_uri)) {
        $by = $_;
        subtest "$name: $by" => sub {
            my @create = ( grant_management_action => 'create' );
            my $first  = grant( $op, $send->( {@create} ) );
            ok( $first, 'signed action applied' );
            is( grant( $op, $send->( {}, @create ) ),
                undef, 'action of the URL ignored' );

            my $second = grant(
                $op,
                $send->(
                    {@create},
                    grant_management_action => 'replace',
                    grant_id                => $first
                )
            );
            ok( $second, 'grant created' );
            isnt( $second, $first, 'the URL cannot designate another grant' );

            my @strict = ( client_id => 'strict' );
            is( getRedirection( $send->( {@strict}, @strict, @create ) ),
                undef, 'a required action must be signed' );
            ok(
                grant(
                    $op, $send->( { @strict, @create }, @strict ), 'strict'
                ),
                'required and signed'
            );
        };
    }
}

clean_sessions();
done_testing();

# grant_id of the token response, undef without grant
sub grant {
    my ( $op, $res, $client ) = @_;
    my ($code) = ( getRedirection($res) // '' ) =~ /[?&]code=([^&]+)/;
    ok( $code, 'code issued' ) or return 'no code';
    return expectJSON(
        codeGrantWithSecret(
            $op, $client // 'rp',
            'secret', $code, 'http://rp.com/'
        )
    )->{grant_id};
}

sub object {
    return encode_jwt(
        payload => JSON->new->ascii->encode( { %request, @_ } ),
        alg     => 'HS256',
        key     => 'secret',
    );
}

sub op {
    my ($plugins) = @_;
    my %rp = (
        oidcRPMetaDataOptionsClientSecret   => 'secret',
        oidcRPMetaDataOptionsIDTokenSignAlg => 'RS256',
        oidcRPMetaDataOptionsAccessTokenJWT => 1,
        oidcRPMetaDataOptionsRequestUris    => 'http://request.uri/*',
        oidcRPMetaDataOptionsRedirectUris   => 'http://rp.com/',
        oidcRPMetaDataOptionsPAR            => 'allowed',
        oidcRPMetaDataOptionsBypassConsent  => 1,
    );
    return LLNG::Manager::Test->new(
        {
            ini => {
                logLevel                              => 'error',
                domain                                => 'idp.com',
                portal                                => 'http://auth.op.com/',
                authentication                        => 'Demo',
                userDB                                => 'Same',
                issuerDBOpenIDConnectActivation       => 1,
                customPlugins                         => $plugins,
                oidcServiceAllowAuthorizationCodeFlow => 1,
                oidcServiceMetaDataPushedAuthURI      => 'par',
                oidcServicePushedAuthExpiration       => 60,

                # The mock only replaces the standard LWP agent
                oidcJarAllowPrivateHosts => 1,
                oidcRPMetaDataOptions    => {
                    rp => {
                        %rp,
                        oidcRPMetaDataOptionsClientID        => 'rp',
                        oidcRPMetaDataOptionsGrantManagement => 'allowed',
                    },
                    strict => {
                        %rp,
                        oidcRPMetaDataOptionsClientID        => 'strict',
                        oidcRPMetaDataOptionsGrantManagement => 'required',
                    },
                },
                oidcServicePrivateKeySig => oidc_key_op_private_sig,
                oidcServicePublicKeySig  => oidc_cert_op_public_sig,
            },
        }
    );
}
