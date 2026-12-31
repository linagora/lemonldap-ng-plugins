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
use Time::Fake;

# RFC 9101 section 6.3: once a request object is used, only its parameters
# count, whatever the URL says and whatever the plugin order.

our $served;
LWP::Protocol::PSGI->register(
    sub { [ 200, [ 'Content-Type' => 'application/jwt' ], [$served] ] } );

# Records the request as the plugins leave it to the core
our $seen;
{

    package t::JarProbe;
    use Mouse;
    extends 'Lemonldap::NG::Portal::Main::Plugin';
    use constant hook => {
        oidcGenerateCode => sub {
            my ( $self, $req, $oidc_request ) = @_;
            $main::seen = {%$oidc_request};
            return 0;
        }
    };
    sub init { 1 }
    $INC{'t/JarProbe.pm'} = 1;
}

my $n      = 0;
my %signed = (
    response_type => 'code',
    client_id     => 'rpid',
    scope         => 'openid',
    state         => 'signed-state',
    redirect_uri  => 'http://rp.com/',
);

# The URL repeats what OpenID Connect requires there, and adds the rest
my %extra = (
    response_type         => 'code',
    client_id             => 'rpid',
    scope                 => 'openid profile email',
    state                 => 'url-state',
    nonce                 => 'url-nonce',
    acr_values            => 'loa-5',
    claims                => '{"id_token":{"acr":{"value":"loa-5"}}}',
    prompt                => 'consent',
    max_age               => '1',
    login_hint            => 'url-hint',
    ui_locales            => 'fr',
    display               => 'popup',
    code_challenge        => 'url-challenge',
    code_challenge_method => 'plain',
    response_mode         => 'form_post',
);

sub object {
    my (%claims) = @_;
    return encode_jwt(
        payload => JSON::to_json( { %signed, %claims } ),
        alg     => 'HS256',
        key     => 'rpid',
    );
}

foreach my $order (
    '::Plugins::OIDCJar',
    '::Plugins::OIDCJar ::Plugins::OIDCPushedAuthRequest ::Plugins::OIDCJarm',
    '::Plugins::OIDCJarm ::Plugins::OIDCPushedAuthRequest ::Plugins::OIDCJar',
  )
{
    my $op = op($order);
    my $id = login( $op, 'french' );

    foreach my $by (qw(request request_uri)) {
        subtest "$order: $by, the URL cannot add anything" => sub {
            undef $seen;
            local $served = object();
            my $res = authorize( $op, $id, { %extra, jar( $by, $served ) } );
            my ($loc) = expectRedirection( $res, qr#(http://rp\.com/.*)# );
            like( $loc, qr/state=signed-state/, 'signed state' );
            my ($code) = $loc =~ /[?&]code=([^&]*)/;
            ok( $code, 'code in the query' ) or return;

            is( $seen->{scope}, 'openid', 'signed scope' );
            ok( !defined $seen->{$_}, "$_ of the URL ignored" )
              for grep { !exists $signed{$_} } sort keys %extra;

            # The code_challenge of the URL does not bind the code
            expectJSON( codeGrant( $op, 'rpid', $code, 'http://rp.com/' ) );
        };

        subtest "$order: $by, signed parameters without copy in the URL" =>
          sub {
            undef $seen;
            local $served = object( nonce => 'signed-nonce', max_age => 7200 );
            my $res = authorize( $op, $id,
                { client_id => 'rpid', jar( $by, $served ) } );
            expectRedirection( $res,
qr#http://rp\.com/.*code=.*state=signed-state|http://rp\.com/.*state=signed-state.*code=#
            );
            is( $seen->{nonce},   'signed-nonce', 'signed nonce' );
            is( $seen->{max_age}, 7200,           'signed max_age' );
          };
    }

    subtest "$order: a parameter that is not signed is missing" => sub {
        foreach my $param (qw(response_type scope redirect_uri)) {
            my $res = authorize(
                $op, $id,
                {
                    %extra,
                    redirect_uri => 'http://rp.com/',
                    request      => object( $param => undef )
                }
            );
            unlike( getRedirection($res) // '',
                qr/[?&]code=/, "$param of the URL is not used" );
        }
    };

    subtest "$order: client_id and response_type must match" => sub {
        my $res = authorize( $op, $id,
            { %extra, request => object( client_id => 'other' ) } );
        unlike( getRedirection($res) // '',
            qr/[?&]code=/, 'another client_id is refused' );
        $res = authorize( $op, $id,
            { %extra, response_type => 'id_token', request => object() } );
        unlike( getRedirection($res) // '',
            qr/[?&]code=/, 'another response_type is refused' );
    };

    if ( $order =~ /Jarm/ ) {
        subtest "$order: response_mode of the URL" => sub {
            my $res = authorize(
                $op, $id,
                {
                    %extra,
                    response_mode => 'query.jwt',
                    request       => object()
                }
            );
            my ($loc) = expectRedirection( $res, qr#(http://rp\.com/.*)# );
            like( $loc, qr/[?&]code=/, 'plain response, as signed' );
            unlike( $loc, qr/[?&]response=/, 'no JARM response' );
        };
    }

    if ( $order =~ /Pushed/ ) {
        subtest "$order: request object in a pushed request" => sub {
            undef $seen;
            my $push = buildForm(
                {
                    %extra,
                    redirect_uri => 'http://rp.com/',
                    request      => object()
                }
            );
            my $par = $op->_post(
                '/oauth2/par',
                IO::String->new($push),
                accept => 'application/json',
                length => length($push),
                custom => {
                    HTTP_AUTHORIZATION => 'Basic '
                      . encode_base64( 'rpid:rpid', '' ),
                },
            );
            is( $par->[0], 201, 'pushed' );
            my $res = authorize(
                $op, $id,
                {
                    %extra,
                    request     => object( scope => 'openid email' ),
                    request_uri => from_json( $par->[2]->[0] )->{request_uri},
                }
            );
            expectRedirection( $res, qr#http://rp\.com/.*signed-state# );
            is( $seen->{scope}, 'openid', 'scope of the pushed object' );
            ok( !defined $seen->{$_}, "$_ outside the object ignored" )
              for grep { !exists $signed{$_} } sort keys %extra;
        };

        subtest "$order: a signed request_uri is not followed" => sub {
            my $res = authorize(
                $op, $id,
                {
                    client_id => 'rpid',
                    request   => object(
                        request_uri => 'urn:ietf:params:oauth:request_uri:abc',
                        request     => 'x.y.z',
                    )
                }
            );
            expectRedirection( $res, qr#http://rp\.com/.*code=# );
        };
    }

    # The same request is presented again after the consent
    subtest "$order: the request object survives the consent" => sub {
        foreach my $by (qw(request request_uri)) {
            local $served = object(
                client_id => 'consent',
                scope     => 'openid email',
                prompt    => 'consent',
                jti       => "consent-$$-" . $n++,
            );
            my $user = login( $op, $by eq 'request' ? 'rtyler' : 'dwho' );
            my %url  = (
                %extra,
                client_id    => 'consent',
                scope        => 'openid profile',
                redirect_uri => 'http://rp.com/',
                jar( $by, $served )
            );
            my $res = authorize( $op, $user, \%url );
            my ( $host, $uri, $query ) =
              expectForm( $res, '#', undef, 'confirm' );
            my $post = sub {
                return $op->_post(
                    '/oauth2/authorize',
                    IO::String->new($query),
                    accept => 'text/html',
                    cookie => "lemonldap=$_[0]",
                    length => length($query),
                );
            };
            my $thief = login( $op, 'french' );
            unlike( getRedirection( $post->($thief) ) // '',
                qr/[?&]code=/, "$by: refused for another session" );

            $res = $post->($user);
            my ($code) =
              expectRedirection( $res, qr#http://rp\.com/.*code=([^&]*)# );
            ok( $code, "$by: accepted after the consent" ) or return;
            my $tok = expectJSON(
                codeGrantWithSecret(
                    $op, 'consent', 'rpid', $code, 'http://rp.com/'
                )
            );
            unlike( $tok->{scope} // '', qr/profile/, "$by: signed scope" );

            $res = authorize( $op, $user, \%url );
            like(
                getRedirection($res) // '',
                qr/error=invalid_request_object/,
                "$by: a new use of the object is a replay"
            );

            # Neither can the accepted form give a second code
            like(
                getRedirection( $post->($user) ) // '',
                qr/error=invalid_request_object/,
                "$by: the form cannot be posted twice"
            );
        }
    };

    # The request is stored, then restored after the new authentication
    subtest "$order: the request object survives a new authentication" => sub {
        my $user   = login( $op, 'french' );
        my $object = object( jti => "reauth-$$-" . $n++, prompt => 'login' );
        Time::Fake->offset("+20m");
        my $res =
          authorize( $op, $user, { client_id => 'rpid', request => $object } );
        my $pdata = expectCookie( $res, 'lemonldappdata' );
        ok( $pdata, 'request stored' );

        my ( $host, $uri, $query ) =
          expectForm( $res, undef, '/renewsession', 'confirm' );
        $res = $op->_post(
            $uri,
            IO::String->new($query),
            accept => 'text/html',
            cookie => "lemonldap=$user; lemonldappdata=$pdata",
            length => length($query),
        );
        $pdata = expectCookie( $res, 'lemonldappdata' );
        ( $host, $uri, $query ) =
          expectForm( $res, undef, undef, 'upgrading', 'url' );
        $query .= '&user=french&password=french';
        $res = $op->_post(
            $uri || '/renewsession',
            IO::String->new($query),
            accept => 'text/html',
            cookie => "lemonldap=$user; lemonldappdata=$pdata",
            length => length($query),
        );
        $user  = expectCookie($res);
        $pdata = expectCookie( $res, 'lemonldappdata' );
        ($uri) = expectRedirection( $res, qr#http://auth\.op\.com(/.*)# );
        $res = $op->_get(
            $uri,
            accept => 'text/html',
            cookie => "lemonldap=$user; lemonldappdata=$pdata",
        );
        expectRedirection( $res, qr#http://rp\.com/.*code=# );

        $res = authorize(
            $op, $user,
            {
                client_id    => 'rpid',
                redirect_uri => 'http://rp.com/',
                request      => $object
            }
        );
        like(
            getRedirection($res) // '',
            qr/error=invalid_request_object/,
            'a new use of the object is a replay'
        );
        Time::Fake->reset;
    };
}

clean_sessions();
done_testing();

sub jar {
    my ( $by, $jwt ) = @_;
    return $by eq 'request'
      ? ( request => $jwt )
      : ( request_uri => 'http://request.uri/object' );
}

sub op {
    my ($plugins) = @_;
    my %rp = (
        oidcRPMetaDataOptionsIDTokenSignAlg => 'RS256',
        oidcRPMetaDataOptionsUserIDAttr     => '',
        oidcRPMetaDataOptionsRequestUris    => 'http://request.uri/*',
        oidcRPMetaDataOptionsRedirectUris   => 'http://rp.com/',
        oidcRPMetaDataOptionsPAR            => 'allowed',
        oidcRPMetaDataOptionsJarm           => 'allowed',
        oidcRPMetaDataOptionsJarSigAlg      => 'HS256',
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
                customPlugins                         => "$plugins t::JarProbe",
                oidcServiceAllowAuthorizationCodeFlow => 1,
                oidcServiceAllowImplicitFlow          => 1,
                oidcServiceMetaDataPushedAuthURI      => 'par',
                oidcServicePushedAuthExpiration       => 60,

                # The mock only replaces the standard LWP agent
                oidcJarAllowPrivateHosts        => 1,
                oidcServiceMetaDataAuthnContext => { 'loa-5' => 5 },
                oidcRPMetaDataOptions           => {
                    rp => {
                        %rp,
                        oidcRPMetaDataOptionsClientID      => 'rpid',
                        oidcRPMetaDataOptionsClientSecret  => 'rpid',
                        oidcRPMetaDataOptionsBypassConsent => 1,
                    },
                    consent => {
                        %rp,
                        oidcRPMetaDataOptionsClientID => 'consent',

                        # object() signs with this key
                        oidcRPMetaDataOptionsClientSecret  => 'rpid',
                        oidcRPMetaDataOptionsBypassConsent => 0,
                    },
                },
                oidcServicePrivateKeySig => oidc_key_op_private_sig,
                oidcServicePublicKeySig  => oidc_cert_op_public_sig,
            },
        }
    );
}
