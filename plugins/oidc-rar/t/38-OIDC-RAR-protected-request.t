use warnings;
use Test::More;
use strict;
use IO::String;
use LWP::UserAgent;
use LWP::Protocol::PSGI;
use MIME::Base64 qw(encode_base64);
use JSON;
use Crypt::JWT qw(encode_jwt);

BEGIN {
    require 't/test-lib.pm';
    require 't/oidc-lib.pm';
}

# Once the client signed or pushed its request, the authorization_details of
# the URL do not count and those of the client are not lost, whatever the
# plugins installed and their order.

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

sub details {
    return [
        {
            type             => 'payment_initiation',
            instructedAmount => { currency => 'EUR', amount => $_[0] },
            creditorName     => $_[1] // 'Bob',
        }
    ];
}

my ( $rar, $jar, $par ) =
  map { "::Plugins::$_" } qw(OIDCRichAuthRequest OIDCJar OIDCPushedAuthRequest);

foreach my $plugins (
    [$rar],
    [ $rar, $jar ],
    [ $jar, $rar ],
    [ $rar, $par ],
    [ $par, $jar, $rar ],
    [ $rar, $jar, $par ],
  )
{
    my $name = join ', ', map { s/.*:://r } @$plugins;
    my $op   = op( join ', ', @$plugins );
    my $id   = login( $op, 'french' );

    foreach my $by (qw(request request_uri)) {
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

        subtest "$name: $by" => sub {
            my $url = encode_json( details(9) );
            is(
                amount(
                    $op,
                    $send->(
                        { authorization_details => details(1) },
                        authorization_details => $url
                    )
                ),
                1,
                'signed details win over the URL'
            );
            is(
                amount(
                    $op, $send->( { authorization_details => details(1) } )
                ),
                1,
                'details signed only'
            );
            is(
                amount(
                    $op,
                    $send->(
                        {
                            authorization_details => encode_json( details(1) )
                        }
                    )
                ),
                1,
                'details signed as a string'
            );
            is( amount( $op, $send->( {}, authorization_details => $url ) ),
                undef, 'details of the URL only are ignored' );

            my $res = $send->(
                { authorization_details => [ { type => 'other' } ] },
                authorization_details => $url
            );
            unlike( getRedirection($res) // '',
                qr/[?&]code=/, 'signed details are checked' );
        };
    }

    subtest "$name: bad signature" => sub {
        my $jwt = object( authorization_details => details(1) );
        $jwt =~ s/\.[^.]*\z/.AAAA/;
        my $res = authorize( $op, $id, { %request, request => $jwt } );
        unlike( getRedirection($res) // '', qr/[?&]code=/, 'refused' );
    };

    if ( grep { $_ eq $par } @$plugins ) {
        subtest "$name: request object in a pushed request" => sub {
            my $uri = pushed(
                $op,
                {
                    %request,
                    authorization_details => encode_json( details(5) ),
                    request => object( authorization_details => details(1) ),
                }
            );
            is(
                amount(
                    $op,
                    authorize(
                        $op, $id,
                        {
                            client_id             => 'rp',
                            request_uri           => $uri,
                            authorization_details => encode_json( details(9) ),
                        }
                    )
                ),
                1,
                'only the signed details count'
            );
        };
    }

    # The consent page is about the signed details, and posting it again must
    # give the same ones
    subtest "$name: consent" => sub {
        foreach my $who ( 'Bob', "Ren\x{e9}", "\x{141}ukasz" ) {
            my $user = login( $op, 'dwho' );
            my $jwt  = object(
                client_id             => 'consent',
                authorization_details => details( 1, $who )
            );
            my $res = authorize(
                $op, $user,
                {
                    %request,
                    client_id             => 'consent',
                    request               => $jwt,
                    authorization_details => encode_json( details(9) ),
                }
            );
            my ( $host, $uri, $query ) =
              expectForm( $res, '#', undef, 'confirm' );
            $res = $op->_post(
                '/oauth2/authorize',
                IO::String->new($query),
                accept => 'text/html',
                cookie => "lemonldap=$user",
                length => length($query),
            );
            is( amount( $op, $res, 'consent' ), 1,
                'consented details granted' );
        }
    };
}

subtest 'details in the sessions' => sub {
    my $plugin =
      op($rar)
      ->p->loadedModules->{
        'Lemonldap::NG::Portal::Plugins::OIDCRichAuthRequest'};
    my $key = $plugin->SESSION_KEY;
    foreach my $who ( "Ren\x{e9}", "\x{141}ukasz" ) {
        my $stored = $plugin->_toSession( details( 1, $who ) );
        unlike( $stored, qr/[^\x20-\x7E]/, 'stored as ASCII' );
        is_deeply(
            $plugin->_fromSession( { $key => $stored } ),
            details( 1, $who ),
            'read back'
        );
        is_deeply(
            $plugin->_fromSession( { $key => details( 1, $who ) } ),
            details( 1, $who ),
            'session of an earlier version'
        );
    }
    is_deeply( $plugin->_toSession( details(1) ),
        details(1), 'ASCII details are still a list' );
    is( $plugin->_fromSession( {} ), undef, 'no details' );
};

subtest 'values of the client in the logs' => sub {
    my $op   = op($rar);
    my $id   = login( $op, 'french' );
    my $evil = "x\nforged\r\e[31m" . 'A' x 1000;
    my $go   = sub {
        my (%params) = @_;
        return sub { authorize( $op, $id, { %request, %params } ) };
    };
    my $typed = encode_json( [ { type => $evil } ] );
    logged( 'RAR: type `', $go->( authorization_details => $typed ) );
    logged(
        'RAR: client_id ',
        sub {

            # LLNG 3.0 refuses an unknown client before the hook
            my $plugin = $op->p->loadedModules->{
                'Lemonldap::NG::Portal::Plugins::OIDCRichAuthRequest'};
            $plugin->parseAuthorizationDetails( undef,
                { client_id => $evil, authorization_details => '[]' } );
        }
    );
    logged(
        'RAR: malformed authorization_details JSON',
        $go->( authorization_details => "[\nforged" )
    );
};

clean_sessions();
done_testing();

# Run $code, then check that the value of the client is logged after $prefix, on
# a single short line
sub logged {
    my ( $prefix, $code ) = @_;
    my @lines;
    my $add = sub { push @lines, $_[1]; 1 };
    {
        no warnings qw(redefine once);

        package Lemonldap::NG::Common::Logger::Std;
        local ( *error, *warn, *notice, *info, *debug ) = ($add) x 5;
        $code->();
    }
    my @found = grep { /^\Q$prefix\E.*forged/s } @lines;
    ok( scalar @found, "logged: $prefix" );
    ok( !( grep { /[^\x20-\x7E]/ or length > 400 } @found ),
        'on a single short line' )
      or diag explain \@found;
}

# Amount granted in the token response, undef without details
sub amount {
    my ( $op, $res, $client ) = @_;
    $client //= 'rp';
    my ($code) = ( getRedirection($res) // '' ) =~ /[?&]code=([^&]+)/;
    ok( $code, 'code issued' ) or return 'no code';
    my $json = expectJSON(
        codeGrantWithSecret( $op, $client, 'secret', $code, 'http://rp.com/' )
    );
    my $detail = ( $json->{authorization_details} || [] )->[0] || {};
    return scalar $detail->{instructedAmount}->{amount};
}

sub object {
    return encode_jwt(
        payload => JSON->new->ascii->encode( { %request, @_ } ),
        alg     => 'HS256',
        key     => 'secret',
    );
}

sub pushed {
    my ( $op, $params ) = @_;
    my $form = buildForm($params);
    my $res  = $op->_post(
        '/oauth2/par',
        IO::String->new($form),
        accept => 'application/json',
        length => length($form),
        custom => {
            HTTP_AUTHORIZATION => 'Basic '
              . encode_base64( "$params->{client_id}:secret", '' ),
        },
    );
    is( $res->[0], 201, 'pushed' );
    return from_json( $res->[2]->[0] )->{request_uri};
}

sub op {
    my ($plugins) = @_;
    my %rp = (
        oidcRPMetaDataOptionsClientSecret   => 'secret',
        oidcRPMetaDataOptionsIDTokenSignAlg => 'RS256',
        oidcRPMetaDataOptionsRequestUris    => 'http://request.uri/*',
        oidcRPMetaDataOptionsRedirectUris   => 'http://rp.com/',
        oidcRPMetaDataOptionsPAR            => 'allowed',
        oidcRPMetaDataOptionsAuthorizationDetailsEnabled => 1,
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
                oidcServiceAuthorizationDetailsTypes  => 'payment_initiation',

                # The mock only replaces the standard LWP agent
                oidcJarAllowPrivateHosts => 1,
                oidcRPMetaDataOptions    => {
                    rp => {
                        %rp,
                        oidcRPMetaDataOptionsClientID      => 'rp',
                        oidcRPMetaDataOptionsBypassConsent => 1,
                    },
                    consent => {
                        %rp,
                        oidcRPMetaDataOptionsClientID      => 'consent',
                        oidcRPMetaDataOptionsBypassConsent => 0,
                    },
                },
                oidcServicePrivateKeySig => oidc_key_op_private_sig,
                oidcServicePublicKeySig  => oidc_cert_op_public_sig,
            },
        }
    );
}
