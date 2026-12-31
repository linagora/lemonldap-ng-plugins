use warnings;
use Test::More;
use strict;
use IO::String;
use LWP::UserAgent;
use LWP::Protocol::PSGI;
use Plack::Request;
use Plack::Response;
use MIME::Base64 qw(encode_base64url);
use JSON;

BEGIN {
    require 't/test-lib.pm';
    require 't/oidc-lib.pm';
}

eval { require Crypt::JWT };
if ($@) {
    plan skip_all => 'Crypt::JWT unavailable';
}
Crypt::JWT->import(qw(encode_jwt));

my $debug = 'error';
my $op    = op();
my $i = $op->p->loadedModules->{'Lemonldap::NG::Portal::Issuer::OpenIDConnect'};

# Shared state used by the mock request_uri HTTP server.
our %mockResponse = (
    body         => undef,
    content_type => 'application/jwt',
    status       => 200,
);
our %hosts;

LWP::Protocol::PSGI->register(
    sub {
        my $req = Plack::Request->new(@_);
        $hosts{ $req->uri->host }++;
        is( $req->uri->host, 'request.uri', 'only authorized URI is called' );

        my $res = Plack::Response->new( $mockResponse{status} );
        $res->content_type( $mockResponse{content_type} );
        $res->header( Location => $mockResponse{location} )
          if $mockResponse{location};
        $res->body( defined $mockResponse{body} ? $mockResponse{body} : '' );
        return $res->finalize;
    }
);

# Helpers -------------------------------------------------------------------

# Only the parameters of the request object count (RFC 9101 section 6.3)
my %required = ( response_type => 'code', scope => 'openid' );

sub signedRequestObject {
    my ($payload) = @_;
    return $i->createJWT( { %required, %$payload }, 'HS256', 'rp' );
}

sub encryptedRequestObject {
    my ($payload) = @_;
    my $signed = signedRequestObject($payload);
    return encode_jwt(
        payload => $signed,
        alg     => 'RSA-OAEP',
        enc     => 'A128CBC-HS256',
        key     => \oidc_cert_op_public_sig(),
    );
}

sub makeAlgNoneJwt {
    my ($payload) = @_;
    my $header =
      encode_base64url( JSON::to_json( { alg => 'none', typ => 'JWT' } ) );
    my $body = encode_base64url( JSON::to_json($payload) );
    return "$header.$body.";
}

# Tests ---------------------------------------------------------------------

subtest 'Signed request object via `request` parameter' => sub {
    my $idpId = login( $op, 'french' );
    my $res   = authorize(
        $op, $idpId,
        {
            response_type => 'code',
            client_id     => 'rpid',
            scope         => 'openid',
            state         => 'xxyy',
            request       => signedRequestObject( {
                    state        => 'xxyy',
                    client_id    => 'rpid',
                    redirect_uri => 'http://redirect.uri/',
                }
            ),
        }
    );
    expectRedirection( $res, qr,http://redirect.uri/.*state=xxyy, );
};

subtest 'Encrypted + signed request object (JWE wrapping JWS)' => sub {
    my $idpId = login( $op, 'french' );
    my $res   = authorize(
        $op, $idpId,
        {
            response_type => 'code',
            client_id     => 'rpid',
            scope         => 'openid',
            state         => 'enc1',
            request       => encryptedRequestObject( {
                    state        => 'enc1',
                    client_id    => 'rpid',
                    redirect_uri => 'http://redirect.uri/',
                }
            ),
        }
    );
    expectRedirection( $res, qr,http://redirect.uri/.*state=enc1, );
};

subtest 'Signed request object via `request_uri`' => sub {
    local %mockResponse = (
        body => signedRequestObject( {
                state        => 'uri1',
                client_id    => 'rpid',
                redirect_uri => 'http://redirect.uri/',
            }
        ),
        content_type => 'application/jwt',
        status       => 200,
    );

    my $idpId = login( $op, 'french' );
    my $res   = authorize(
        $op, $idpId,
        {
            response_type => 'code',
            client_id     => 'rpid',
            scope         => 'openid',
            state         => 'uri1',
            request_uri   => 'http://request.uri/valid',
        }
    );
    expectRedirection( $res, qr,http://redirect.uri/.*state=uri1, );
};

subtest 'request_uri still works after the plugin is initialised twice' => sub {
    my $jar = $op->p->loadedModules->{'Lemonldap::NG::Portal::Plugins::OIDCJar'};
    my $before = $i->can('getRequestJWT');
    ok( $jar->_installCoreFetchGuard, 'second install succeeds' );
    ok( $jar->_installCoreFetchGuard, 'third install succeeds' );
    is( $i->can('getRequestJWT'), $before, 'wrapper is not stacked' );

    local %mockResponse = (
        body => signedRequestObject( {
                state        => 'twice',
                client_id    => 'rpid',
                redirect_uri => 'http://redirect.uri/',
            }
        ),
        content_type => 'application/jwt',
        status       => 200,
    );
    my $idpId = login( $op, 'french' );
    my $res   = authorize(
        $op, $idpId,
        {
            response_type => 'code',
            client_id     => 'rpid',
            scope         => 'openid',
            state         => 'twice',
            request_uri   => 'http://request.uri/valid',
        }
    );
    expectRedirection( $res, qr,http://redirect.uri/.*state=twice, );
};

subtest 'a wrapper installed after JAR is kept on re-init' => sub {
    my $jar = $op->p->loadedModules->{'Lemonldap::NG::Portal::Plugins::OIDCJar'};
    my $pkg = ref $i;
    my $cur = $i->can('getRequestJWT');
    my ( $foreign, $fetches ) = ( 0, 0 );
    {
        no strict 'refs';
        no warnings 'redefine';
        *{"${pkg}::getRequestJWT"} = sub { $foreign++; $cur->(@_) };
    }
    my $orig_fetch = \&Lemonldap::NG::Portal::Plugins::OIDCJar::_fetchRequestUri;
    {
        no warnings 'redefine';
        *Lemonldap::NG::Portal::Plugins::OIDCJar::_fetchRequestUri =
          sub { $fetches++; $orig_fetch->(@_) };
    }
    ok( $jar->_installCoreFetchGuard, 're-init after a foreign wrapper' );
    my $now = $i->can('getRequestJWT');
    ok( $jar->_installCoreFetchGuard, 'another re-init' );
    is( $i->can('getRequestJWT'), $now, 'no further stacking' );

    local %mockResponse = (
        body => signedRequestObject( {
                client_id    => 'rpid',
                redirect_uri => 'http://redirect.uri/',
            }
        ),
        content_type => 'application/jwt',
        status       => 200,
    );
    my $jwt = $i->getRequestJWT('http://request.uri/valid');
    ok( $jwt, 'request object fetched through the wrapper chain' );
    is( $foreign, 1, 'foreign wrapper is still called once' );
    is( $fetches, 1, 'JAR fetch runs exactly once' );
    {
        no warnings 'redefine';
        *Lemonldap::NG::Portal::Plugins::OIDCJar::_fetchRequestUri =
          $orig_fetch;
    }
};

subtest 'request_uri: invalid Content-Type' => sub {
    local %mockResponse = (
        body         => 'foo',
        content_type => 'text/plain',
        status       => 200,
    );

    my $idpId = login( $op, 'french' );
    my $res   = authorize(
        $op, $idpId,
        {
            response_type => 'code',
            client_id     => 'rpid',
            scope         => 'openid',
            state         => 'uri2',
            redirect_uri  => 'http://redirect.uri/',
            request_uri   => 'http://request.uri/bad-ctype',
        }
    );
    expectRedirection( $res,
        qr,http://redirect.uri/.*error=invalid_request_uri, );
};

subtest 'request_uri: response too large' => sub {
    local %mockResponse = (
        body         => 'A' x 200_000,
        content_type => 'application/jwt',
        status       => 200,
    );

    my $idpId = login( $op, 'french' );
    my $res   = authorize(
        $op, $idpId,
        {
            response_type => 'code',
            client_id     => 'rpid',
            scope         => 'openid',
            state         => 'uri3',
            redirect_uri  => 'http://redirect.uri/',
            request_uri   => 'http://request.uri/too-big',
        }
    );
    expectRedirection( $res,
        qr,http://redirect.uri/.*error=invalid_request_uri, );
};

subtest 'request_uri: HTTP error' => sub {
    local %mockResponse = (
        body         => 'oops',
        content_type => 'text/plain',
        status       => 500,
    );

    my $idpId = login( $op, 'french' );
    my $res   = authorize(
        $op, $idpId,
        {
            response_type => 'code',
            client_id     => 'rpid',
            scope         => 'openid',
            state         => 'uri4',
            redirect_uri  => 'http://redirect.uri/',
            request_uri   => 'http://request.uri/boom',
        }
    );
    expectRedirection( $res,
        qr,http://redirect.uri/.*error=invalid_request_uri, );
};

subtest 'request_uri: a redirect is not followed' => sub {
    local %mockResponse = (
        body => signedRequestObject( {
                client_id    => 'rpid',
                redirect_uri => 'http://redirect.uri/',
            }
        ),
        content_type => 'application/jwt',
        status       => 302,
        location     => 'http://evil.example.com/x',
    );
    local %hosts;

    my $idpId = login( $op, 'french' );
    my $res   = authorize(
        $op, $idpId,
        {
            response_type => 'code',
            client_id     => 'rpid',
            scope         => 'openid',
            state         => 'uri5',
            redirect_uri  => 'http://redirect.uri/',
            request_uri   => 'http://request.uri/redirect',
        }
    );
    ok( !$hosts{'evil.example.com'}, 'no request outside the allowlist' );
    unlike( getHeader( $res, 'Location' ) // '', qr/[?&]code=/,
        'a 302 is not a request object' );
    expectRedirection( $res,
        qr,http://redirect.uri/.*error=invalid_request_uri, );
};

subtest 'request_uri: the pre-authentication fetch does not redirect' => sub {
    local %mockResponse = (
        body => signedRequestObject( {
                client_id    => 'rpid',
                redirect_uri => 'http://redirect.uri/',
            }
        ),
        content_type => 'application/jwt',
        status       => 302,
        location     => 'http://evil.example.com/x',
    );
    local %hosts;

    # No session: exportRequestParameters() (beforeAuth) fetches the
    # request_uri before oidcGotRequest runs.
    my $res = $op->_get(
        '/oauth2/authorize',
        query => buildForm( {
                response_type => 'code',
                client_id     => 'rpid',
                scope         => 'openid',
                state         => 'uri6',
                redirect_uri  => 'http://redirect.uri/',
                request_uri   => 'http://request.uri/redirect-pre',
            }
        ),
        accept => 'text/html',
    );
    ok( $hosts{'request.uri'}, 'the allowed request_uri was fetched' );
    ok( !$hosts{'evil.example.com'}, 'no request outside the allowlist' );
    unlike( getHeader( $res, 'Location' ) // '', qr/[?&]code=/,
        'no code issued' );
};

subtest 'require_signed_request_object enforces presence' => sub {
    my $idpId = login( $op, 'french' );
    my $res   = authorize(
        $op, $idpId,
        {
            response_type => 'code',
            client_id     => 'strict',
            scope         => 'openid',
            state         => 'sx',
            redirect_uri  => 'http://redirect.uri/',
        }
    );
    expectRedirection( $res,
        qr,http://redirect.uri/.*error=request_not_supported, );
};

subtest 'Undecryptable JWE yields invalid_request_object' => sub {

    # Random bytes assembled in JWE shape: 5 dot-separated base64url segments.
    my $bogus = join '.',
      map { encode_base64url($_) } ( 'HDR', 'KEY', 'IV', 'CT', 'TAG' );

    my $idpId = login( $op, 'french' );
    my $res   = authorize(
        $op, $idpId,
        {
            response_type => 'code',
            client_id     => 'rpid',
            scope         => 'openid',
            state         => 'enc2',
            redirect_uri  => 'http://redirect.uri/',
            request       => $bogus,
        }
    );
    expectRedirection( $res,
        qr,http://redirect.uri/.*error=invalid_request_object, );
};

subtest 'compressed request objects are refused before any decoding' => sub {
    my %payload = (
        %required,
        client_id    => 'rpid',
        redirect_uri => 'http://redirect.uri/',
    );
    my @jws = ( payload => {%payload}, alg => 'HS256', key => 'rpid' );
    my @jwe = (
        alg => 'RSA-OAEP',
        enc => 'A128CBC-HS256',
        key => \oidc_cert_op_public_sig(),
    );
    my $zipped = encode_jwt( @jws, zip => 'deflate' );
    my %cases  = (
        jws       => $zipped,
        jwe       => encode_jwt(
            @jwe,
            payload => encode_jwt(@jws),
            zip     => 'deflate'
        ),
        nested => encode_jwt( @jwe, payload => $zipped ),
    );

    my $calls = 0;
    no warnings 'redefine';
    my $orig = \&Crypt::JWT::_payload_unzip;
    local *Crypt::JWT::_payload_unzip = sub { $calls++; $orig->(@_) };

    my $idpId = login( $op, 'french' );
    my $try   = sub {
        return authorize(
            $op, $idpId,
            {
                response_type => 'code',
                client_id     => 'rpid',
                scope         => 'openid',
                state         => 'zip',
                redirect_uri  => 'http://redirect.uri/',
                @_,
            }
        );
    };

    # Same objects without compression
    foreach my $jwt ( encode_jwt(@jws),
        encode_jwt( @jwe, payload => encode_jwt(@jws) ) )
    {
        expectRedirection( $try->( request => $jwt ),
            qr,http://redirect.uri/.*code=, );
    }
    foreach my $case ( sort keys %cases ) {
        local %mockResponse = (
            body         => $cases{$case},
            content_type => 'application/jwt',
            status       => 200,
        );
        foreach my $param (
            [ request     => $cases{$case} ],
            [ request_uri => 'http://request.uri/zip' ]
          )
        {
            $calls = 0;
            expectRedirection( $try->(@$param),
                qr,http://redirect.uri/.*error=invalid_request_object, );
            is( $calls, 0, "$case in $param->[0]: nothing was inflated" );
        }
    }
};

subtest 'JWS with alg:none is rejected' => sub {
    my $idpId = login( $op, 'french' );
    my $res   = authorize(
        $op, $idpId,
        {
            response_type => 'code',
            client_id     => 'rpid',
            scope         => 'openid',
            state         => 'none1',
            redirect_uri  => 'http://redirect.uri/',
            request       => makeAlgNoneJwt( {
                    client_id    => 'rpid',
                    redirect_uri => 'http://redirect.uri/',
                }
            ),
        }
    );

    expectRedirection( $res,
        qr,http://redirect.uri/.*error=invalid_request_object, );
};

subtest 'Valid claims (iss/aud/exp/nbf/iat/jti) are accepted' => sub {
    my $now   = time;
    my $idpId = login( $op, 'french' );
    my $res   = authorize(
        $op, $idpId,
        {
            response_type => 'code',
            client_id     => 'rpid',
            scope         => 'openid',
            state         => 'claims1',
            request       => signedRequestObject( {
                    iss          => 'rpid',
                    aud          => 'http://auth.op.com/',
                    exp          => $now + 60,
                    nbf          => $now - 10,
                    iat          => $now,
                    jti          => 'jti-valid-' . $now,
                    state        => 'claims1',
                    client_id    => 'rpid',
                    redirect_uri => 'http://redirect.uri/',
                }
            ),
        }
    );
    expectRedirection( $res, qr,http://redirect.uri/.*state=claims1, );
};

subtest 'iss mismatch is rejected' => sub {
    my $idpId = login( $op, 'french' );
    my $res   = authorize(
        $op, $idpId,
        {
            response_type => 'code',
            client_id     => 'rpid',
            scope         => 'openid',
            state         => 'iss1',
            redirect_uri  => 'http://redirect.uri/',
            request       => signedRequestObject( {
                    iss          => 'wrong-client',
                    client_id    => 'rpid',
                    redirect_uri => 'http://redirect.uri/',
                }
            ),
        }
    );
    expectRedirection( $res,
        qr,http://redirect.uri/.*error=invalid_request_object, );
};

subtest 'aud mismatch is rejected' => sub {
    my $idpId = login( $op, 'french' );
    my $res   = authorize(
        $op, $idpId,
        {
            response_type => 'code',
            client_id     => 'rpid',
            scope         => 'openid',
            state         => 'aud1',
            redirect_uri  => 'http://redirect.uri/',
            request       => signedRequestObject( {
                    aud          => 'https://other.example.com/',
                    client_id    => 'rpid',
                    redirect_uri => 'http://redirect.uri/',
                }
            ),
        }
    );
    expectRedirection( $res,
        qr,http://redirect.uri/.*error=invalid_request_object, );
};

subtest 'Expired request object is rejected' => sub {
    my $idpId = login( $op, 'french' );
    my $res   = authorize(
        $op, $idpId,
        {
            response_type => 'code',
            client_id     => 'rpid',
            scope         => 'openid',
            state         => 'exp1',
            redirect_uri  => 'http://redirect.uri/',
            request       => signedRequestObject( {
                    exp          => time - 3600,
                    client_id    => 'rpid',
                    redirect_uri => 'http://redirect.uri/',
                }
            ),
        }
    );
    expectRedirection( $res,
        qr,http://redirect.uri/.*error=invalid_request_object, );
};

subtest 'Request object not yet valid (nbf in future) is rejected' => sub {
    my $idpId = login( $op, 'french' );
    my $res   = authorize(
        $op, $idpId,
        {
            response_type => 'code',
            client_id     => 'rpid',
            scope         => 'openid',
            state         => 'nbf1',
            redirect_uri  => 'http://redirect.uri/',
            request       => signedRequestObject( {
                    nbf          => time + 3600,
                    client_id    => 'rpid',
                    redirect_uri => 'http://redirect.uri/',
                }
            ),
        }
    );
    expectRedirection( $res,
        qr,http://redirect.uri/.*error=invalid_request_object, );
};

subtest 'jti replay is rejected' => sub {
    my $jti     = 'jti-replay-' . time;
    my $now     = time;
    my $payload = {
        iat          => $now,
        exp          => $now + 60,
        jti          => $jti,
        state        => 'jti1',
        client_id    => 'rpid',
        redirect_uri => 'http://redirect.uri/',
    };

    # First use: must succeed
    my $idpId = login( $op, 'french' );
    my $res   = authorize(
        $op, $idpId,
        {
            response_type => 'code',
            client_id     => 'rpid',
            scope         => 'openid',
            state         => 'jti1',
            request       => signedRequestObject($payload),
        }
    );
    expectRedirection( $res, qr,http://redirect.uri/.*state=jti1, );

    # Second use with same jti: must be rejected
    $idpId = login( $op, 'french' );
    $res   = authorize(
        $op, $idpId,
        {
            response_type => 'code',
            client_id     => 'rpid',
            scope         => 'openid',
            state         => 'jti2',
            redirect_uri  => 'http://redirect.uri/',
            request       => signedRequestObject($payload),
        }
    );
    expectRedirection( $res,
        qr,http://redirect.uri/.*error=invalid_request_object, );
};

subtest 'iat older than JarMaxAge is rejected' => sub {
    my $idpId = login( $op, 'french' );
    my $res   = authorize(
        $op, $idpId,
        {
            response_type => 'code',
            client_id     => 'maxage',
            scope         => 'openid',
            state         => 'age1',
            redirect_uri  => 'http://redirect.uri/',
            request       => $i->createJWT( {
                    iat          => time - 3600,
                    client_id    => 'maxage',
                    redirect_uri => 'http://redirect.uri/',
                },
                'HS256',
                'rpMaxAge'
            ),
        }
    );
    expectRedirection( $res,
        qr,http://redirect.uri/.*error=invalid_request_object, );
};

subtest 'Discovery advertises JAR metadata fields' => sub {
    my $res = $op->_get('/.well-known/openid-configuration');
    expectOK($res);
    my $md = expectJSON($res);

    ok(
        ref $md->{request_object_signing_alg_values_supported} eq 'ARRAY',
        'request_object_signing_alg_values_supported is an array'
    );
    ok(
        ref $md->{request_object_encryption_alg_values_supported} eq 'ARRAY',
        'request_object_encryption_alg_values_supported is an array'
    );
    ok(
        ref $md->{request_object_encryption_enc_values_supported} eq 'ARRAY',
        'request_object_encryption_enc_values_supported is an array'
    );
    ok(
        defined $md->{require_signed_request_object},
        'require_signed_request_object is advertised'
    );

    my %sigAlgs =
      map { $_ => 1 } @{ $md->{request_object_signing_alg_values_supported} };
    ok( !$sigAlgs{none},
        '"none" is never advertised as a JAR signing algorithm' );
    ok( $sigAlgs{RS256}, 'RS256 advertised for JAR signatures' );
};

subtest 'request object: non-Latin-1 jti' => sub {
    my $idpId = login( $op, 'french' );
    my $jwt   = encode_jwt(
        payload => JSON->new->ascii->encode( {
                %required,
                client_id    => 'rpid',
                redirect_uri => 'http://redirect.uri/',
                jti          => "\x{263a}abc" . time,
            }
        ),
        alg => 'HS256',
        key => 'rpid',
    );
    my %params = (
        response_type => 'code',
        client_id     => 'rpid',
        scope         => 'openid',
        state         => 'widejti',
        redirect_uri  => 'http://redirect.uri/',
        request       => $jwt,
    );

    my $res = eval { authorize( $op, $idpId, {%params} ) };
    is( $@, '', 'no die' );
    like( getRedirection($res) // '',
        qr/[?&]code=/, 'the request object is accepted' );

    $res = authorize( $op, $idpId, {%params} );
    like(
        getRedirection($res) // '',
        qr/error=invalid_request_object/,
        'the second use is refused as a replay'
    );
};

subtest 'request object: dates that are not numbers are refused' => sub {
    my $idpId = login( $op, 'french' );
    for my $claims (
        { exp => [ time + 600 ] },
        { exp => { a => 1 } },
        { exp => 'NaN' },
        { exp => 'Inf' },
        { exp => '1e400' },
        { nbf => 'NaN' },
        { nbf => [1] },
      )
    {
        my $res = authorize(
            $op, $idpId,
            {
                response_type => 'code',
                client_id     => 'rpid',
                scope         => 'openid',
                state         => 'dates',
                redirect_uri  => 'http://redirect.uri/',
                request       => signedRequestObject( {
                        client_id    => 'rpid',
                        redirect_uri => 'http://redirect.uri/',
                        %$claims,
                    }
                ),
            }
        );
        like(
            getRedirection($res) // '',
            qr/error=invalid_request_object/,
            to_json($claims) . ' refused'
        );
    }

    my $res = authorize(
        $op, $idpId,
        {
            response_type => 'code',
            client_id     => 'maxage',
            scope         => 'openid',
            state         => 'dates',
            redirect_uri  => 'http://redirect.uri/',
            request       => $i->createJWT( {
                    iat          => [1],
                    client_id    => 'maxage',
                    redirect_uri => 'http://redirect.uri/',
                },
                'HS256',
                'rpMaxAge'
            ),
        }
    );
    like(
        getRedirection($res) // '',
        qr/error=invalid_request_object/,
        'iat list refused when JarMaxAge applies'
    );
};

subtest 'request object: a jti of any kind cannot be used twice' => sub {
    my $idpId = login( $op, 'french' );
    my $n     = 0;
    for my $jti ( ['jti-list'], { id => 'jti-obj' }, '', '0' ) {
        $n++;
        my %params = (
            response_type => 'code',
            client_id     => 'rpid',
            scope         => 'openid',
            state         => "jtikinds$n",
            redirect_uri  => 'http://redirect.uri/',
            request       => signedRequestObject( {
                    client_id    => 'rpid',
                    redirect_uri => 'http://redirect.uri/',
                    jti          => $jti,
                }
            ),
        );

        my $first = authorize( $op, $idpId, {%params} );
        if ( ref $jti or !length $jti ) {
            like(
                getRedirection($first) // '',
                qr/error=invalid_request_object/,
                to_json($jti) . ' refused on first use'
            );
        }
        else {
            like( getRedirection($first) // '',
                qr/[?&]code=/, to_json($jti) . ' accepted on first use' );
        }

        my $second = authorize( $op, $idpId, {%params} );
        unlike( getRedirection($second) // '',
            qr/[?&]code=/, to_json($jti) . ' cannot be used twice' );
    }
};

subtest 'request object: signed payload is not a JSON object' => sub {
    my $idpId = login( $op, 'french' );
    for my $payload ( '12', '[1,2]', '"abc"' ) {
        my $res = eval {
            authorize(
                $op, $idpId,
                {
                    response_type => 'code',
                    client_id     => 'rpid',
                    scope         => 'openid',
                    redirect_uri  => 'http://redirect.uri/',
                    state         => 'nonobj',
                    request       => encode_jwt(
                        payload => $payload,
                        alg     => 'HS256',
                        key     => 'rpid',
                    ),
                }
            );
        };
        is( $@, '', "no die for $payload" );
        like(
            getRedirection($res) // '',
            qr/error=invalid_request_object/,
            "$payload refused"
        );
    }
};

clean_sessions();
done_testing();

sub op {
    return LLNG::Manager::Test->new( {
            ini => {
                logLevel                        => $debug,
                domain                          => 'idp.com',
                portal                          => 'http://auth.op.com/',
                authentication                  => 'Demo',
                userDB                          => 'Same',
                issuerDBOpenIDConnectActivation => 1,
                customPlugins                   => '::Plugins::OIDCJar',
                oidcRPMetaDataExportedVars      => {
                    rp => {
                        email       => "mail",
                        family_name => "cn",
                        name        => "cn"
                    }
                },
                oidcServiceAllowAuthorizationCodeFlow => 1,
                oidcJarRequestUriMaxSize              => 65536,
                oidcJarRequestUriTimeout              => 10,

                # The mock only replaces the standard LWP agent, and
                # request.uri does not resolve. See 35-OIDC-JAR-fetch.t for
                # the default agent.
                oidcJarAllowPrivateHosts => 1,
                oidcRPMetaDataOptions                 => {
                    rp => {
                        oidcRPMetaDataOptionsDisplayName    => 'RP',
                        oidcRPMetaDataOptionsClientID       => 'rpid',
                        oidcRPMetaDataOptionsClientSecret   => 'rpid',
                        oidcRPMetaDataOptionsIDTokenSignAlg => 'RS256',
                        oidcRPMetaDataOptionsBypassConsent  => 1,
                        oidcRPMetaDataOptionsUserIDAttr     => '',
                        oidcRPMetaDataOptionsRequestUris    =>
                          'http://request.uri/*',
                        oidcRPMetaDataOptionsRedirectUris =>
                          'http://redirect.uri/',
                        oidcRPMetaDataOptionsJarSigAlg => 'HS256',
                        oidcRPMetaDataOptionsJarEncAlg => 'RSA-OAEP',
                        oidcRPMetaDataOptionsJarEncEnc => 'A128CBC-HS256',
                    },
                    strict => {
                        oidcRPMetaDataOptionsDisplayName    => 'Strict',
                        oidcRPMetaDataOptionsClientID       => 'strict',
                        oidcRPMetaDataOptionsClientSecret   => 'strictsecret',
                        oidcRPMetaDataOptionsIDTokenSignAlg => 'RS256',
                        oidcRPMetaDataOptionsBypassConsent  => 1,
                        oidcRPMetaDataOptionsUserIDAttr     => '',
                        oidcRPMetaDataOptionsRedirectUris   =>
                          'http://redirect.uri/',
                        oidcRPMetaDataOptionsRequireSignedRequestObject => 1,
                    },
                    rpMaxAge => {
                        oidcRPMetaDataOptionsDisplayName    => 'MaxAge',
                        oidcRPMetaDataOptionsClientID       => 'maxage',
                        oidcRPMetaDataOptionsClientSecret   => 'maxage',
                        oidcRPMetaDataOptionsIDTokenSignAlg => 'RS256',
                        oidcRPMetaDataOptionsBypassConsent  => 1,
                        oidcRPMetaDataOptionsUserIDAttr     => '',
                        oidcRPMetaDataOptionsRedirectUris   =>
                          'http://redirect.uri/',
                        oidcRPMetaDataOptionsJarSigAlg => 'HS256',
                        oidcRPMetaDataOptionsJarMaxAge => 60,
                    },
                },
                oidcOPMetaDataOptions           => {},
                oidcOPMetaDataJSON              => {},
                oidcOPMetaDataJWKS              => {},
                oidcServiceMetaDataAuthnContext => {
                    'loa-1' => 1,
                    'loa-2' => 2,
                    'loa-3' => 3,
                    'loa-4' => 4,
                    'loa-5' => 5,
                },
                oidcServicePrivateKeySig => oidc_key_op_private_sig,
                oidcServicePublicKeySig  => oidc_cert_op_public_sig,
                oidcServicePrivateKeyEnc => oidc_key_op_private_sig,
                oidcServicePublicKeyEnc  => oidc_cert_op_public_sig,
            },
        }
    );
}
