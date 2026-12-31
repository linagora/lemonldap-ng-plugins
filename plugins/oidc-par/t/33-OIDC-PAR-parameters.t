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

# RFC 9126 section 4: once a pushed request is resolved, only the pushed
# parameters count, and none of them is lost. When PAR is required, nothing
# but a request pushed by this client is accepted.

our $served;
LWP::Protocol::PSGI->register(
    sub { [ 200, [ 'Content-Type' => 'application/jwt' ], [$served] ] } );

# Records the request as the plugins leave it to the core
our $seen;
{

    package t::ParProbe;
    use Mouse;
    extends 'Lemonldap::NG::Portal::Main::Plugin';
    use constant hook => {
        oidcGotRequest => sub {
            my ( $self, $req, $oidc_request ) = @_;
            $main::seen = {%$oidc_request};
            return 0;
        }
    };
    sub init { 1 }
    $INC{'t/ParProbe.pm'} = 1;
}

my %request = (
    response_type => 'code',
    client_id     => 'rp',
    scope         => 'openid',
    redirect_uri  => 'http://rp.com/',
);
my %other = (
    state                   => 'a-state',
    nonce                   => 'a-nonce',
    response_mode           => 'query',
    display                 => 'page',
    prompt                  => 'consent',
    max_age                 => '7200',
    ui_locales              => 'fr',
    login_hint              => 'a-hint',
    acr_values              => 'loa-1',
    claims                  => '{"id_token":{"acr":{"value":"loa-1"}}}',
    code_challenge          => 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
    code_challenge_method   => 'S256',
    authorization_details   => '[{"type":"x"}]',
    grant_management_action => 'create',
    grant_id                => 'a-grant',
    dpop_jkt                => 'a-thumbprint',
);

my $op = op('::Plugins::OIDCPushedAuthRequest');
my $id = login( $op, 'french' );
my $issuer =
  $op->p->loadedModules->{'Lemonldap::NG::Portal::Issuer::OpenIDConnect'};

subtest 'the URL cannot add a parameter to a pushed request' => sub {
    my $uri = pushed( $op, {%request} );
    my $res = authorize(
        $op, $id,
        {
            %other,
            client_id   => 'rp',
            scope       => 'openid profile',
            request_uri => $uri,
            resource    => 'https://api.example.com',
        }
    );
    expectRedirection( $res, qr#http://rp\.com/.*code=# );
    is( $seen->{scope}, 'openid', 'pushed scope' );
    ok( !defined $seen->{$_}, "$_ of the URL ignored" )
      for ( sort( keys %other ), 'resource', 'request_uri' );
};

subtest 'every pushed parameter is restored' => sub {
    my $uri     = pushed( $op, { %request, %other, a_new_param => 'x' } );
    my %changed = map { $_ => 'url' } keys %other;
    my $res     = authorize( $op, $id,
        { %changed, client_id => 'rp', request_uri => $uri } );
    expectRedirection( $res, qr#http://rp\.com/.*code=# );
    is( $seen->{$_},          $other{$_}, $_ ) for sort keys %other;
    is( $seen->{a_new_param}, 'x',        'a parameter unknown to the plugin' );
};

subtest 'essential acr in the pushed claims' => sub {
    my $claims = '{"id_token":{"acr":{"essential":true,"values":["loa-5"]}}}';
    my $uri    = pushed( $op, { %request, claims => $claims } );
    my $res = authorize( $op, $id, { client_id => 'rp', request_uri => $uri } );
    is( $seen->{claims}, $claims, 'claims given to the core' );
  SKIP: {
        skip 'this LLNG does not read "acr" in claims', 1
          unless $issuer->can('_get_acr_claim');
        unlike( getRedirection($res) // '',
            qr/[?&]code=/, 'no code without the required level' );
    }

    $uri = pushed( $op, {%request} );
    $res = authorize( $op, $id,
        { client_id => 'rp', request_uri => $uri, claims => $claims } );
    expectRedirection( $res, qr#http://rp\.com/.*code=# );
};

subtest 'what can be pushed' => sub {
    my $form = buildForm( {%request} );
    my $res  = push_form( $op, 'rp',
        "$form&resource=https%3A%2F%2Fa&resource=https%3A%2F%2Fb&state=" );
    is( $res->[0], 201, '"resource" may be repeated' );
    authorize( $op, $id,
        { client_id => 'rp', request_uri => uri_of($res), state => 'x' } );
    is_deeply(
        $seen->{resource},
        [ 'https://a', 'https://b' ],
        'both values are kept'
    );
    ok( !defined $seen->{state}, 'an empty parameter is omitted' );

    $res = push_form( $op, 'rp', "$form&scope=openid+profile" );
    is( $res->[0], 400, 'another repeated parameter is refused' );
    is( from_json( $res->[2]->[0] )->{error}, 'invalid_request', 'error' );

    $res = push_form( $op, 'rp', "$form&request_uri=http%3A%2F%2Fr.uri%2Fx" );
    is( $res->[0], 400, 'request_uri is refused' );

    $res = push_form( $op, 'rp',
        "$form&_jarRequestProcessed=1&client_secret=s3cret" );
    authorize( $op, $id, { client_id => 'rp', request_uri => uri_of($res) } );
    ok( !defined $seen->{$_}, "$_ is not a request parameter" )
      foreach (qw(_jarRequestProcessed client_secret));
};

subtest 'a request object cannot keep the request_uri alive' => sub {
    my $uri = pushed(
        $op,
        {
            %request,
            request => object( _parSessionId => '', client_id => 'rp' )
        }
    );
    my %params = ( client_id => 'rp', request_uri => $uri );
    expectRedirection( authorize( $op, $id, {%params} ),
        qr#http://rp\.com/.*code=# );
    expectPortalError( authorize( $op, $id, {%params} ),
        24, 'request_uri is single-use' );
};

foreach my $plugins (
    '::Plugins::OIDCPushedAuthRequest',
    '::Plugins::OIDCPushedAuthRequest, ::Plugins::OIDCJar',
    '::Plugins::OIDCJar, ::Plugins::OIDCPushedAuthRequest',
  )
{
    my $op = op($plugins);
    my $id = login( $op, 'french' );

    subtest "PAR required: $plugins" => sub {
        my %strict = ( %request, client_id => 'strict' );
        my $urn    = 'urn:ietf:params:oauth:request_uri:';
        my $mine   = pushed( $op, {%strict} );
        local $served = object( client_id => 'strict' );
        my %cases = (
            'a registered request_uri' =>
              { request_uri => 'http://request.uri/object' },
            'a request object'     => { request => $served },
            'a signed request_uri' => {
                request => object( client_id => 'strict', request_uri => $mine )
            },
            'the request_uri of another client' =>
              { request_uri => pushed( $op, {%request} ) },
            'an unknown request_uri'    => { request_uri => $urn . 'a' x 64 },
            'an empty identifier'       => { request_uri => $urn },
            'a request_uri with a tail' => { request_uri => "$mine\n" },
            'an SSO session'            => { request_uri => "$urn$id" },
        );
        foreach my $case ( sort keys %cases ) {
            my $res =
              authorize( $op, $id, { %strict, %{ $cases{$case} } } );
            unlike( getRedirection($res) // '',
                qr/[?&]code=/, "$case is refused" );
            expectPortalError( $res, 24, $case );
        }

        # The client is only named by the request object
        my %anonymous = ( %strict, request => $served );
        delete $anonymous{client_id};
        unlike( getRedirection( authorize( $op, $id, \%anonymous ) ) // '',
            qr/[?&]code=/, 'a request without client_id is refused' );

        my $res = authorize( $op, $id,
            { client_id => 'strict', request_uri => $mine } );
        expectRedirection( $res, qr#http://rp\.com/.*code=# );
    };

    subtest "PAR allowed: $plugins" => sub {
        local $served = object( client_id => 'rp' );
        my $res = authorize( $op, $id,
            { %request, request_uri => 'http://request.uri/object' } );
        expectRedirection( $res, qr#http://rp\.com/.*code=# );
    };
}

subtest 'values of the client in the logs' => sub {
    my $op   = op('::Plugins::OIDCPushedAuthRequest, ::Plugins::OIDCJar');
    my $id   = login( $op, 'french' );
    my $evil = "x\nforged\r\e[31m" . 'A' x 1000;
    logged(
        'PAR: client_id mismatch (param: ',
        sub {
            push_form( $op, 'rp',
                buildForm( { %request, client_id => $evil } ) );
        }
    );
    logged(
        'PAR: redirect_uri ',
        sub {
            push_form( $op, 'rp',
                buildForm( { %request, redirect_uri => "http://$evil" } ) );
        }
    );
    my $uri = pushed( $op, {%request} );
    logged(
        'PAR: client_id mismatch (request: ',
        sub {

            # LLNG 3.0 refuses an unknown client before the hook
            my $par = $op->p->loadedModules->{
                'Lemonldap::NG::Portal::Plugins::OIDCPushedAuthRequest'};
            $par->resolvePushedRequest( undef,
                { client_id => $evil, request_uri => $uri } );
        }
    );

    # The names of the pushed parameters are free too
    my $form =
      buildForm( { %request, request => object( client_id => 'rp' ) } );
    $uri = uri_of( push_form( $op, 'rp', "$form&x%0Aforged=1" ) );
    logged(
        'JAR: ignored parameters',
        sub {
            authorize( $op, $id, { client_id => 'rp', request_uri => $uri } );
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

sub object {
    return encode_jwt(
        payload => JSON::to_json( { %request, @_ } ),
        alg     => 'HS256',
        key     => 'secret',
    );
}

sub push_form {
    my ( $op, $client, $form ) = @_;
    return $op->_post(
        '/oauth2/par',
        IO::String->new($form),
        accept => 'application/json',
        length => length($form),
        custom => {
            HTTP_AUTHORIZATION => 'Basic '
              . encode_base64( "$client:secret", '' ),
        },
    );
}

sub uri_of { return from_json( $_[0]->[2]->[0] )->{request_uri} }

sub pushed {
    my ( $op, $params ) = @_;
    my $res = push_form( $op, $params->{client_id}, buildForm($params) );
    is( $res->[0], 201, 'pushed' );
    return uri_of($res);
}

sub op {
    my ($plugins) = @_;
    my %rp = (
        oidcRPMetaDataOptionsClientSecret   => 'secret',
        oidcRPMetaDataOptionsIDTokenSignAlg => 'RS256',
        oidcRPMetaDataOptionsBypassConsent  => 1,
        oidcRPMetaDataOptionsRequestUris    => 'http://request.uri/*',
        oidcRPMetaDataOptionsRedirectUris   => 'http://rp.com/',
    );
    return LLNG::Manager::Test->new(
        {
            ini => {
                logLevel                        => 'error',
                domain                          => 'idp.com',
                portal                          => 'http://auth.op.com/',
                authentication                  => 'Demo',
                userDB                          => 'Same',
                issuerDBOpenIDConnectActivation => 1,
                customPlugins                   => "$plugins, t::ParProbe",
                oidcServiceAllowAuthorizationCodeFlow => 1,
                oidcServiceMetaDataPushedAuthURI      => 'par',
                oidcServicePushedAuthExpiration       => 60,

                # The mock only replaces the standard LWP agent
                oidcJarAllowPrivateHosts        => 1,
                oidcServiceMetaDataAuthnContext =>
                  { 'loa-1' => 1, 'loa-5' => 5 },
                oidcRPMetaDataOptions => {
                    rp => {
                        %rp,
                        oidcRPMetaDataOptionsClientID => 'rp',
                        oidcRPMetaDataOptionsPAR      => 'allowed',
                    },
                    strict => {
                        %rp,
                        oidcRPMetaDataOptionsClientID => 'strict',
                        oidcRPMetaDataOptionsPAR      => 'required',
                    },
                },
                oidcServicePrivateKeySig => oidc_key_op_private_sig,
                oidcServicePublicKeySig  => oidc_cert_op_public_sig,
            },
        }
    );
}
