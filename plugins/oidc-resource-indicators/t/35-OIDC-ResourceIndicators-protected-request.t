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

# Once the client signed or pushed its request, the resource of the URL does not
# count and the one of the client is not lost, whatever the plugins installed
# and their order.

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
  map { "::Plugins::$_" }
  qw(OIDCResourceIndicators OIDCJar OIDCPushedAuthRequest);
my ( $a1, $a2 ) = ( 'https://api1.example.com', 'https://api2.example.com' );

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
            is( apis( $op, $send->( { resource => $a1 }, resource => $a2 ) ),
                $a1, 'the signed resource wins over the URL' );
            is( apis( $op, $send->( { resource => $a1 } ) ),
                $a1, 'resource signed only' );
            is( apis( $op, $send->( { resource => [ $a1, $a2 ] } ) ),
                "$a1 $a2", 'list of signed resources' );
            is( apis( $op, $send->( {}, resource => $a2 ) ),
                '', 'resource of the URL only is ignored' );
        };
    }

    if ( grep { $_ eq $par } @$plugins ) {
        subtest "$name: pushed request" => sub {
            my $go = sub {
                my (%push) = @_;
                my $uri = pushed( $op, { %request, %push } );
                return apis(
                    $op,
                    authorize(
                        $op, $id,
                        {
                            client_id   => 'rp',
                            request_uri => $uri,
                            resource    => $a2,
                        }
                    )
                );
            };
            is( $go->(),                  '', 'the URL cannot add a resource' );
            is( $go->( resource => $a1 ), $a1, 'pushed resource kept' );
            is(
                $go->(
                    resource => $a2,
                    request  => object( resource => $a1 )
                ),
                $a1,
                'only the signed resource counts in a pushed request object'
            );
        };
    }
}

my $op = op($plugin);
my $id = login( $op, 'french' );

subtest 'grant_type in the URL does not skip the rules of the RS' => sub {
    foreach my $grant ( undef, 'client_credentials' ) {
        my $res = authorize(
            $op, $id,
            {
                %request,
                scope    => 'openid secret:read',
                resource => $a1,
                ( $grant ? ( grant_type => $grant ) : () ),
            }
        );
        my ($code) = expectRedirection( $res, qr#[?&]code=([^&]+)# );
        my $json = expectJSON(
            codeGrantWithSecret( $op, 'rp', 'secret', $code, 'http://rp.com/' )
        );
        my $intro = expectJSON(
            introspect_as( $op, 'rp', 'secret', $json->{access_token} ) );
        unlike( $intro->{scope}, qr/secret:read/,
            'refused scope: ' . ( $grant // 'no grant_type' ) );
    }
};

# The router accepts anything after the authorization endpoint: the path is not
# a proof that the request is a token request.
subtest 'no path skips the rules of the RS' => sub {
    my $op    = op( join ', ', $jar, $par, $plugin );
    my $id    = login( $op, 'french' );
    my %req   = ( %request, scope => 'openid secret:read', resource => $a1 );
    my %cases = (
        plain  => sub { return %req },
        signed => sub {
            return (
                client_id     => 'rp',
                response_type => 'code',
                request       => object(%req)
            );
        },
        pushed => sub {
            return ( client_id => 'rp', request_uri => pushed( $op, {%req} ) );
        },
    );
    foreach my $case ( sort keys %cases ) {
        foreach my $end ( '', '/token', '/token/', '//token', '/oauth2/token' )
        {
            my $res = $op->_get(
                "/oauth2/authorize$end",
                query => buildForm(
                    { $cases{$case}->(), grant_type => 'client_credentials' }
                ),
                accept => 'text/html',
                cookie => "lemonldap=$id",
            );
            my ($code) = expectRedirection( $res, qr#[?&]code=([^&]+)# );
            my $json = expectJSON(
                codeGrantWithSecret(
                    $op, 'rp', 'secret', $code, 'http://rp.com/'
                )
            );
            unlike( id_token_payload( $json->{access_token} )->{scope},
                qr/secret:read/, "$case, /oauth2/authorize$end" );
        }
    }

    # Endpoints that are not the authorization one, such as CIBA
    my $ri = $op->p->loadedModules->{
        'Lemonldap::NG::Portal::Plugins::OIDCResourceIndicators'};
    foreach my $path ( '/oauth2/bc-authorize/token', '/oauth2/x/oauth2/token' )
    {
        my $req    = t::PathReq->new( $path, { rs_audiences => [$a1] } );
        my $scopes = [ 'openid', 'secret:read' ];
        $ri->evaluateRSScopes( $req, $scopes, 'rp' );
        is_deeply( $scopes, ['openid'], $path );
    }
};

{

    package t::PathReq;
    sub new         { return bless { path => $_[1], data => $_[2] }, $_[0] }
    sub data        { return $_[0]->{data} }
    sub path_info   { return $_[0]->{path} }
    sub param       { return 'client_credentials' }
    sub sessionInfo { return {} }
    sub userData    { return {} }
}

# After a login, the request is not in the URL any more: the consent form must
# carry the resource.
subtest 'plain request: resource kept by the consent form' => sub {
    foreach my $list ( [$a1], [ $a1, $a2 ] ) {
        my $query = buildForm(
            { %request, client_id => 'consent', prompt => 'consent' } );
        $query .= "&resource=$_" for map { s#:#%3A#r =~ s#/#%2F#gr } @$list;
        my $res = $op->_get(
            '/oauth2/authorize',
            query  => $query,
            accept => 'text/html'
        );
        my $pdata = expectCookie( $res, 'lemonldappdata' );
        my $form;
        ( undef, undef, $form ) = expectForm( $res, '#', undef, 'user' );
        $form .= '&user=dwho&password=dwho';
        $res = $op->_post(
            '/oauth2/authorize',
            IO::String->new($form),
            accept => 'text/html',
            cookie => "lemonldappdata=$pdata",
            length => length($form),
        );
        my $user = expectCookie($res);
        ( undef, undef, $form ) = expectForm( $res, undef, undef, 'confirm' );
        $res = $op->_post(
            '/oauth2/authorize',
            IO::String->new($form),
            accept => 'text/html',
            cookie => "lemonldap=$user",
            length => length($form),
        );
        is( apis( $op, $res, 'consent' ), "@$list", 'resource kept' );
    }
};

subtest 'values of the client in the logs' => sub {
    my $evil = "x\nforged\r\e[31m" . 'A' x 1000;
    my $res;
    logged(
        "OIDCResourceIndicators: $_",
        sub {
            $res = authorize( $op, $id, { %request, resource => $evil } );
        }
    ) for ( 'Captured resource param', 'No RS found' );
    my ($code) = expectRedirection( $res, qr#[?&]code=([^&]+)# );
    my $json = expectJSON(
        codeGrantWithSecret( $op, 'rp', 'secret', $code, 'http://rp.com/' ) );
    logged(
        'OIDCResourceIndicators: refresh requested resource(s) outside',
        sub {
            my $query = buildForm(
                {
                    grant_type    => 'refresh_token',
                    refresh_token => $json->{refresh_token},
                    resource      => $evil,
                }
            );
            $op->_post(
                '/oauth2/token',
                IO::String->new($query),
                accept => 'application/json',
                length => length($query),
                custom => {
                    HTTP_AUTHORIZATION => 'Basic '
                      . encode_base64( 'rp:secret', '' ),
                },
            );
        }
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

# APIs in the audience of the access token
sub apis {
    my ( $op, $res, $client ) = @_;
    $client //= 'rp';
    my ($code) = ( getRedirection($res) // '' ) =~ /[?&]code=([^&]+)/;
    ok( $code, 'code issued' ) or return 'no code';
    my $json = expectJSON(
        codeGrantWithSecret( $op, $client, 'secret', $code, 'http://rp.com/' )
    );
    my $aud = id_token_payload( $json->{access_token} )->{aud};
    return join ' ', sort grep { /^https/ } ref $aud ? @$aud : $aud;
}

sub introspect_as {
    my ( $op, $client, $secret, $token ) = @_;
    my $query = buildForm( { token => $token } );
    return $op->_post(
        '/oauth2/introspect',
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
        custom => {
            HTTP_AUTHORIZATION => 'Basic '
              . encode_base64( "$client:$secret", '' ),
        },
    );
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
        oidcRPMetaDataOptionsAccessTokenJWT => 1,
        oidcRPMetaDataOptionsRefreshToken   => 1,
        oidcRPMetaDataOptionsRequestUris    => 'http://request.uri/*',
        oidcRPMetaDataOptionsRedirectUris   => 'http://rp.com/',
        oidcRPMetaDataOptionsPAR            => 'allowed',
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
                oidcServiceAllowOnlyDeclaredScopes    => 0,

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
                    (
                        map {
                            (
                                "api$_" => {
                                    %rp,
                                    oidcRPMetaDataOptionsClientID => "api$_",
                                    oidcRPMetaDataOptionsEnableRI => 1,
                                    oidcRPMetaDataOptionsRIIdentifier =>
                                      "https://api$_.example.com",
                                    oidcRPMetaDataOptionsRIAuthorizedRP =>
                                      'rp consent',
                                    oidcRPMetaDataOptionsRIScopes =>
                                      '{"secret:read":"Secret"}',
                                    oidcRPMetaDataOptionsRIScopeRules =>
                                      '{"secret:read":"0"}',
                                }
                            )
                        } 1 .. 2
                    ),
                },
                oidcServicePrivateKeySig => oidc_key_op_private_sig,
                oidcServicePublicKeySig  => oidc_cert_op_public_sig,
            },
        }
    );
}
