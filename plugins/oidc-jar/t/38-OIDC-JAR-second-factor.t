use warnings;
use Test::More;
use strict;
use IO::String;
use MIME::Base64 qw(encode_base64);
use JSON;
use Crypt::JWT qw(encode_jwt);

BEGIN {
    require 't/test-lib.pm';
    require 't/oidc-lib.pm';
}

# A signed or pushed request, with a single-use jti, is resumed after a login,
# a second factor and a consent: the URL still cannot change it.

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

my %request = (
    response_type => 'code',
    client_id     => 'rp',
    scope         => 'openid',
    state         => 'client-state',
    redirect_uri  => 'http://rp.com/',
    prompt        => 'consent',
);
my %url = (
    %request,
    state => 'url-state',
    nonce => 'url-nonce',
    scope => 'openid email',
);
my $n = 0;

foreach my $plugins (
    '::Plugins::OIDCJar',
    '::Plugins::OIDCPushedAuthRequest, ::Plugins::OIDCJar',
    '::Plugins::OIDCJar, ::Plugins::OIDCPushedAuthRequest',
  )
{
    my $op    = op($plugins);
    my %cases = (
        signed => sub { return ( request => object() ) },
        $plugins =~ /Pushed/
        ? (
            pushed =>
              sub { return ( request_uri => pushed( $op, {%request} ) ) },
            'signed and pushed' => sub {
                return (
                    request_uri => pushed(
                        $op, { %request, state => 'x', request => object() }
                    )
                );
            },
          )
        : ()
    );

    foreach my $case ( sort keys %cases ) {
        subtest "$plugins: $case" => sub {
            my %cookies;
            my $post = sub {
                my ( $uri, $form ) = @_;
                return $op->_post(
                    $uri || '/oauth2/authorize',
                    IO::String->new($form),
                    accept => 'text/html',
                    length => length($form),
                    cookie => join(
                        '; ', map { "$_=$cookies{$_}" } sort keys %cookies
                    ),
                );
            };
            my $keep = sub {
                my ($res) = @_;
                my $new = getCookies($res);
                $cookies{$_} = $new->{$_} for keys %$new;
            };

            my $res = $op->_get(
                '/oauth2/authorize',
                query  => buildForm( { %url, $cases{$case}->() } ),
                accept => 'text/html'
            );
            $keep->($res);

            my ( $host, $uri, $form ) = expectForm( $res, '#', undef, 'user' );
            $res = $post->( $uri, "$form&user=dwho&password=dwho" );
            $keep->($res);

            ( $host, $uri, $form ) = expectForm( $res, undef, undef, 'code' );

            $form =~ s/code=/code=123456/;
            $res = $post->( '/ext2fcheck', $form );
            $keep->($res);
            ok( $cookies{lemonldap}, 'session opened by the second factor' );

            # Back to the stored request
            if ( my $location = getRedirection($res) ) {
                my ( $path, $query ) =
                  $location =~ m#^http://auth\.op\.com(/[^?]*)\??(.*)$#;
                ok( $path, 'back to the issuer' );
                $res = $op->_get(
                    $path,
                    query  => $query,
                    accept => 'text/html',
                    cookie => join(
                        '; ', map { "$_=$cookies{$_}" } sort keys %cookies
                    ),
                );
                $keep->($res);
            }

            ( $host, $uri, $form ) =
              expectForm( $res, undef, undef, 'confirm' );
            $res = $post->( $uri, $form );
            expectRedirection( $res, qr#^http://rp\.com/.*[?&]code=# );
            expectRedirection( $res, qr#[?&]state=client-state(?:&|$)# );
            is( $seen->{scope}, 'openid', 'scope of the client' );
            ok( !defined $seen->{nonce}, 'nonce of the URL ignored' );
        };
    }
}

clean_sessions();
done_testing();

sub object {
    return encode_jwt(
        payload => JSON::to_json( { %request, jti => 'jti-' . $n++ } ),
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
            HTTP_AUTHORIZATION => 'Basic ' . encode_base64( 'rp:secret', '' ),
        },
    );
    is( $res->[0], 201, 'pushed' );
    return from_json( $res->[2]->[0] )->{request_uri};
}

sub op {
    my ($plugins) = @_;
    return LLNG::Manager::Test->new(
        {
            ini => {
                logLevel             => 'error',
                domain               => 'op.com',
                portal               => 'http://auth.op.com/',
                authentication       => 'Demo',
                userDB               => 'Same',
                ext2fActivation      => 1,
                ext2fCodeActivation  => 0,
                ext2FSendCommand     => 't/sendOTP.pl -uid $uid',
                ext2FValidateCommand => 't/vrfyOTP.pl -uid $uid -code $code',
                issuerDBOpenIDConnectActivation => 1,
                customPlugins                   => "$plugins, t::JarProbe",
                oidcServiceAllowAuthorizationCodeFlow => 1,
                oidcServiceMetaDataPushedAuthURI      => 'par',
                oidcServicePushedAuthExpiration       => 60,
                oidcRPMetaDataOptions                 => {
                    rp => {
                        oidcRPMetaDataOptionsClientID       => 'rp',
                        oidcRPMetaDataOptionsClientSecret   => 'secret',
                        oidcRPMetaDataOptionsIDTokenSignAlg => 'RS256',
                        oidcRPMetaDataOptionsBypassConsent  => 0,
                        oidcRPMetaDataOptionsRedirectUris   => 'http://rp.com/',
                        oidcRPMetaDataOptionsPAR            => 'allowed',
                    },
                },
                oidcServicePrivateKeySig => oidc_key_op_private_sig,
                oidcServicePublicKeySig  => oidc_cert_op_public_sig,
            },
        }
    );
}
