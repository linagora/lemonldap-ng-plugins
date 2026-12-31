use warnings;
use Test::More;
use strict;
use IO::String;
use JSON;
use Crypt::JWT qw(encode_jwt decode_jwt);
use Crypt::PK::RSA;
use MIME::Base64;
use LWP::UserAgent;
use LWP::Protocol::PSGI;
use Plack::Request;

BEGIN {
    require 't/test-lib.pm';
    require 't/oidc-lib.pm';
}

# Since LLNG 2.24, dynamic registration resolves the hosts of the URIs that
# the portal may request (jwks_uri, ...) and refuses those that are not
# public. Use a fake resolver, as the core tests do, so that the tests need
# no DNS. Older versions have no resolver: the fake one is then unused.
require Lemonldap::NG::Portal::Plugins::OIDC::DynamicRegistration;
{
    no warnings 'redefine';
    my %hosts = ( 'rp-reg.example.com' => ['93.184.215.14'] );
    *Lemonldap::NG::Portal::Plugins::OIDC::DynamicRegistration::_resolveHost =
      sub { @{ $hosts{ $_[0] } || [] } };
}

# --------------------------------------------------------------------------
# Generate keys for the federated RP and Trust Anchor
# --------------------------------------------------------------------------

# Trust Anchor uses the alt keys from oidc-lib
my $ta_private_key = alt_oidc_key_op_private_sig();
my $ta_public_cert = alt_oidc_cert_op_public_sig();

# Build Trust Anchor JWK from cert
my $ta_pk = Crypt::PK::RSA->new();
$ta_pk->import_key( \$ta_public_cert );
my $ta_jwk = $ta_pk->export_key_jwk( 'public', 1 );
$ta_jwk->{kid} = 'ta-key-1';
$ta_jwk->{use} = 'sig';

# Federated RP: generate a fresh RSA key pair
my $rp_pk = Crypt::PK::RSA->new();
$rp_pk->generate_key(256);    # 256 bytes = 2048 bits
my $rp_private_pem = $rp_pk->export_key_pem('private');
my $rp_jwk         = $rp_pk->export_key_jwk( 'public', 1 );
$rp_jwk->{kid} = 'rp-fed-key-1';
$rp_jwk->{use} = 'sig';

# --------------------------------------------------------------------------
# Build the federation simulation:
#   Trust Anchor: https://ta.example.com
#   Federated RP: https://rp-fed.example.com
#
# The RP's Entity Configuration declares authority_hints => [TA]
# The TA's Entity Configuration has a federation_fetch_endpoint
# The TA's fetch endpoint returns a Subordinate Statement about the RP
# --------------------------------------------------------------------------

my $ta_entity_id = 'https://ta.example.com';
my $rp_entity_id = 'https://rp-fed.example.com';

# RP Entity Configuration (self-signed by RP)
my $rp_entity_config_payload = {
    iss              => $rp_entity_id,
    sub              => $rp_entity_id,
    iat              => time(),
    exp              => time() + 86400,
    jwks             => { keys => [$rp_jwk] },
    authority_hints  => [$ta_entity_id],
    metadata         => {
        openid_relying_party => {
            client_id     => $rp_entity_id,
            client_name   => 'Federated RP',
            redirect_uris => ['https://rp-fed.example.com/callback'],
            response_types => ['code'],
            grant_types    => ['authorization_code'],
            token_endpoint_auth_method => 'none',
            id_token_signed_response_alg => 'RS256',
        },
    },
};

my $rp_entity_config_jwt = encode_jwt(
    payload       => to_json($rp_entity_config_payload),
    alg           => 'RS256',
    key           => $rp_pk,
    extra_headers => { typ => 'entity-statement+jwt', kid => 'rp-fed-key-1' },
);

# TA Entity Configuration (self-signed by TA)
my $ta_entity_config_payload = {
    iss  => $ta_entity_id,
    sub  => $ta_entity_id,
    iat  => time(),
    exp  => time() + 86400,
    jwks => { keys => [$ta_jwk] },
    metadata => {
        federation_entity => {
            federation_fetch_endpoint =>
              'https://ta.example.com/federation_fetch',
            federation_list_endpoint =>
              'https://ta.example.com/federation_list',
        },
    },
};

my $ta_entity_config_jwt = encode_jwt(
    payload       => to_json($ta_entity_config_payload),
    alg           => 'RS256',
    key           => \$ta_private_key,
    extra_headers => { typ => 'entity-statement+jwt', kid => 'ta-key-1' },
);

# Subordinate Statement from TA about RP (signed by TA). It states no metadata,
# which would replace the ones of the RP that the tests change.
my $ta_sub_statement_payload = {
    iss      => $ta_entity_id,
    sub      => $rp_entity_id,
    iat      => time(),
    exp      => time() + 86400,
    jwks     => { keys => [$rp_jwk] },
};

my $ta_sub_statement_jwt = encode_jwt(
    payload       => to_json($ta_sub_statement_payload),
    alg           => 'RS256',
    key           => \$ta_private_key,
    extra_headers => { typ => 'entity-statement+jwt', kid => 'ta-key-1' },
);

# Second federated RP used by the dynamic registration tests
my $reg_entity_id = 'https://rp-reg.example.com';
my $reg_pk        = Crypt::PK::RSA->new();
$reg_pk->generate_key(256);
my $reg_jwk = $reg_pk->export_key_jwk( 'public', 1 );
$reg_jwk->{kid} = 'rp-reg-key-1';
$reg_jwk->{use} = 'sig';

my $reg_metadata = {
    client_id     => $reg_entity_id,
    client_name   => 'Federated Registration RP',
    redirect_uris => ['http://rp-reg.example.com/callback'],
    response_types => ['code'],
    grant_types    => [ 'authorization_code', 'refresh_token' ],
    token_endpoint_auth_method => 'private_key_jwt',
    id_token_signed_response_alg => 'RS256',
};

my $reg_entity_config_payload = {
    iss             => $reg_entity_id,
    sub             => $reg_entity_id,
    iat             => time(),
    exp             => time() + 86400,
    jwks            => { keys => [$reg_jwk] },
    authority_hints => [$ta_entity_id],
    metadata        => { openid_relying_party => $reg_metadata },
};

my $reg_entity_config_jwt = encode_jwt(
    payload       => to_json($reg_entity_config_payload),
    alg           => 'RS256',
    key           => $reg_pk,
    extra_headers => { typ => 'entity-statement+jwt', kid => 'rp-reg-key-1' },
);

my $reg_sub_statement_payload = {
    iss      => $ta_entity_id,
    sub      => $reg_entity_id,
    iat      => time(),
    exp      => time() + 86400,
    jwks     => { keys => [$reg_jwk] },
    metadata => { openid_relying_party => $reg_metadata },
};

my $reg_sub_statement_jwt = encode_jwt(
    payload       => to_json($reg_sub_statement_payload),
    alg           => 'RS256',
    key           => \$ta_private_key,
    extra_headers => { typ => 'entity-statement+jwt', kid => 'ta-key-1' },
);

# --------------------------------------------------------------------------
# Initialize OP with federation config
# --------------------------------------------------------------------------

# Build TA trust anchor config: entity_id => JWKS JSON
my $ta_jwks_json = to_json( { keys => [$ta_jwk] } );

my $op = LLNG::Manager::Test->new( {
        ini => {
            domain                          => 'idp.com',
            portal                          => 'http://auth.op.com/',
            authentication                  => 'Demo',
            userDB                          => 'Same',
            customPlugins                   => '::Plugins::OpenIDFederation',
            issuerDBOpenIDConnectActivation => 1,
            issuerDBOpenIDConnectRule       => '$uid eq "french"',
            oidcServiceAllowDynamicRegistration => 2,
            oidcServiceMetaDataRegistrationURI  => 'register',
            oidcRPMetaDataExportedVars      => {
                rp => {
                    email       => "mail",
                    family_name => "cn",
                    name        => "cn"
                },
            },
            oidcRPMetaDataOptions => {
                rp => {
                    oidcRPMetaDataOptionsDisplayName       => "RP",
                    oidcRPMetaDataOptionsIDTokenExpiration  => 3600,
                    oidcRPMetaDataOptionsClientID           => "rpid",
                    oidcRPMetaDataOptionsIDTokenSignAlg     => "RS256",
                    oidcRPMetaDataOptionsClientSecret       => "rpsecret",
                    oidcRPMetaDataOptionsUserIDAttr         => "",
                    oidcRPMetaDataOptionsBypassConsent      => 1,
                    oidcRPMetaDataOptionsRedirectUris => 'http://rp.com/',
                    oidcRPMetaDataOptionsFederationEntityId =>
                      'https://rp.example.com',
                },
            },
            oidcServicePrivateKeySig => oidc_key_op_private_sig,
            oidcServicePublicKeySig  => oidc_cert_op_public_sig,

            # OpenID Federation config
            oidcFederationEnabled   => 1,
            oidcFederationEntityId  => 'https://op.example.com',
            oidcFederationAllowPrivateHosts => 1,
            oidcFederationCacheTTL          => 0,
            oidcFederationAuthorityHints => 'https://ta.example.com',
            oidcFederationSigningAlg     => 'RS256',
            oidcFederationTrustAnchors   => {
                $ta_entity_id => { jwks => $ta_jwks_json },
            },
        }
    }
);

my $last_fetch_sub;

# Register LWP interceptor AFTER OP creation to override the default handler
LWP::Protocol::PSGI->register(
    sub {
        my $env = $_[0];
        my $uri = ( $env->{REQUEST_URI} || $env->{PATH_INFO} || '' );
        # Reconstruct full URL for matching
        my $scheme = $env->{'psgi.url_scheme'} || 'http';
        my $host   = $env->{HTTP_HOST} || $env->{SERVER_NAME} || '';
        my $full_uri = "${scheme}://${host}${uri}";

        # RP Entity Configuration
        if ( $full_uri =~
            m{^https://rp-fed\.example\.com/\.well-known/openid-federation} )
        {
            return [
                200,
                [ 'Content-Type' => 'application/entity-statement+jwt' ],
                [$rp_entity_config_jwt]
            ];
        }

        # Registration RP Entity Configuration
        elsif ( $full_uri =~
            m{^https://rp-reg\.example\.com/\.well-known/openid-federation} )
        {
            return [
                200,
                [ 'Content-Type' => 'application/entity-statement+jwt' ],
                [$reg_entity_config_jwt]
            ];
        }

        # TA Entity Configuration
        elsif ( $full_uri =~
            m{^https://ta\.example\.com/\.well-known/openid-federation} )
        {
            return [
                200,
                [ 'Content-Type' => 'application/entity-statement+jwt' ],
                [$ta_entity_config_jwt]
            ];
        }

        # TA Fetch endpoint
        elsif ( $full_uri =~
            m{^https://ta\.example\.com/federation_fetch\?sub=} )
        {
            $last_fetch_sub = Plack::Request->new($env)->param('sub');
            my $statement =
              $last_fetch_sub eq $reg_entity_id
              ? $reg_sub_statement_jwt
              : $ta_sub_statement_jwt;
            return [
                200,
                [ 'Content-Type' => 'application/entity-statement+jwt' ],
                [$statement]
            ];
        }

        # Forward all other requests to the OP
        my $req  = Plack::Request->new($env);
        my $path = $env->{PATH_INFO} || '/';
        if ( $env->{QUERY_STRING} ) {
            $path .= '?' . $env->{QUERY_STRING};
        }
        if ( $req->method =~ /^post$/i ) {
            my $s = $req->content;
            return $op->_post(
                $path, IO::String->new($s),
                length => length($s),
                type   => $req->header('Content-Type'),
            );
        }
        else {
            return $op->_get($path);
        }
    }
);

my $res;

# ==========================================================================
# PART 1: Entity Configuration endpoint
# ==========================================================================
note "Testing /.well-known/openid-federation endpoint";

ok(
    $res = $op->_get(
        '/.well-known/openid-federation',
        accept => 'application/entity-statement+jwt',
    ),
    'Get Entity Configuration'
);
is( $res->[0], 200, 'Entity Configuration returns 200' );

my %headers = @{ $res->[1] };
is( $headers{'Content-Type'}, 'application/entity-statement+jwt',
    'Content-Type is application/entity-statement+jwt' );

my $jwt_string = $res->[2]->[0];
ok( $jwt_string, 'Got JWT response body' );

my $payload = decode_jwt( token => $jwt_string, ignore_signature => 1 );
$payload = from_json($payload) unless ref($payload);

is( $payload->{iss}, 'https://op.example.com', 'iss is correct' );
is( $payload->{sub}, 'https://op.example.com', 'sub equals iss' );
ok( $payload->{iat}, 'iat is present' );
ok( $payload->{exp} > $payload->{iat}, 'exp > iat' );

# JWKS
my $jwk = $payload->{jwks}->{keys}->[0];
is( $jwk->{kty}, 'RSA', 'JWK key type is RSA' );
is( $jwk->{use}, 'sig', 'JWK use is sig' );

# authority_hints
is_deeply( $payload->{authority_hints}, ['https://ta.example.com'],
    'authority_hints is correct' );

# metadata
ok( $payload->{metadata}->{openid_provider}->{issuer},
    'openid_provider.issuer is present' );
ok( $payload->{metadata}->{federation_entity}->{federation_fetch_endpoint},
    'federation_fetch_endpoint is present' );

# Self-signature verification
my $op_pk = Crypt::PK::RSA->new();
$op_pk->import_key($jwk);
my $verified = eval { decode_jwt( token => $jwt_string, key => $op_pk ) };
ok( !$@, 'Entity Configuration self-signature is valid' )
  or diag("Sig verify failed: $@");

# ==========================================================================
# PART 2: OIDC Discovery includes federation fields
# ==========================================================================
note "Testing OIDC discovery with federation fields";

ok( $res = $op->_get( '/.well-known/openid-configuration',
        accept => 'application/json' ),
    'Get OIDC metadata' );
my $json = expectJSON($res);
ok( grep( { $_ eq 'automatic' }
        @{ $json->{client_registration_types_supported} } ),
    'automatic registration type is supported' );

# ==========================================================================
# PART 3: Federation list endpoint
# ==========================================================================
note "Testing federation list endpoint";

ok( $res = $op->_get( '/oauth2/federation_list',
        accept => 'application/json' ),
    'Get federation list' );
$json = expectJSON($res);
ok( grep( { $_ eq 'https://rp.example.com' } @$json ),
    'Federation list contains our RP entity ID' );

# ==========================================================================
# PART 4: Federation fetch endpoint
# ==========================================================================
note "Testing federation fetch endpoint";

ok( $res = $op->_get( '/oauth2/federation_fetch',
        query  => 'sub=https://rp.example.com',
        accept => 'application/entity-statement+jwt' ),
    'Fetch Subordinate Statement for known RP' );
is( $res->[0], 200, 'Fetch returns 200' );

$payload = decode_jwt( token => $res->[2]->[0], ignore_signature => 1 );
$payload = from_json($payload) unless ref($payload);
is( $payload->{iss}, 'https://op.example.com',  'Sub Statement iss correct' );
is( $payload->{sub}, 'https://rp.example.com',  'Sub Statement sub correct' );
is( $payload->{metadata}->{openid_relying_party}->{client_id},
    'rpid', 'RP client_id correct' );

# Error cases
ok( $res = $op->_get( '/oauth2/federation_fetch',
        query => 'sub=https://unknown.example.com' ),
    'Fetch unknown entity' );
is( $res->[0], 404, 'Unknown entity returns 404' );

ok( $res = $op->_get('/oauth2/federation_fetch'), 'Fetch without sub' );
is( $res->[0], 400, 'Missing sub returns 400' );

# ==========================================================================
# PART 5: End-to-end federation RP enrollment via trust chain
# ==========================================================================
note "Testing end-to-end federation RP enrollment";

# Authenticate user
my $query = "user=french&password=french";
ok(
    $res = $op->_post(
        "/",
        IO::String->new($query),
        accept => 'text/html',
        length => length($query),
    ),
    "Post authentication"
);
my $idpId = expectCookie($res);

# The federated RP (https://rp-fed.example.com) attempts OIDC authorization
# The OP doesn't know this client_id statically, so getOidcRpConfig hook
# should resolve it via federation trust chain
$query = buildForm( {
    response_type => 'code',
    scope         => 'openid',
    client_id     => $rp_entity_id,
    state         => 'xyzstate',
    redirect_uri  => 'https://rp-fed.example.com/callback',
} );

ok(
    $res = $op->_get(
        "/oauth2/authorize",
        query  => $query,
        accept => 'text/html',
        cookie => "lemonldap=$idpId",
    ),
    "Authorization request from federated RP"
);

# Expect consent form (PE_CONFIRM)
my ( $host, $tmp );
( $host, $tmp, $query ) = expectForm( $res, '#', undef, 'confirm' );
ok( $query, "Got consent form" );

ok(
    $res = $op->_post(
        "/oauth2/authorize",
        IO::String->new($query),
        accept => 'text/html',
        cookie => "lemonldap=$idpId",
        length => length($query),
    ),
    "Post consent confirmation"
);

# Now expect redirect with authorization code
my ($redirect_url) =
  expectRedirection( $res, qr#(https://rp-fed\.example\.com/callback\?.*)# );
ok( $redirect_url, "Got redirect to federated RP callback" );
like( $redirect_url, qr/\bcode=/, "Redirect contains authorization code" );
like( $redirect_url, qr/\bstate=xyzstate\b/, "Redirect contains state" );

note "Federation RP enrollment succeeded - trust chain resolved, code issued";

my $plugin =
  $op->p->loadedModules->{'Lemonldap::NG::Portal::Plugins::OpenIDFederation'};

subtest 'a statement of the wrong JSON type gives no RP and no die' => sub {
    my $saved_ta  = $ta_entity_config_jwt;
    my $saved_sub = $ta_sub_statement_jwt;
    my $saved_rp  = $rp_entity_config_jwt;

    for my $payload (
        '[1,2]',
        to_json( { %$ta_entity_config_payload, metadata => 'abc' } ),
      )
    {
        $ta_entity_config_jwt = encode_jwt(
            payload       => $payload,
            alg           => 'RS256',
            key           => \$ta_private_key,
            extra_headers => { typ => 'entity-statement+jwt', kid => 'ta-key-1' },
        );
        my %config;
        my $ok = eval {
            $plugin->resolveRPFromFederation( undef, $rp_entity_id, \%config );
            1;
        };
        ok( $ok, "no die: $payload" ) or diag $@;
        ok( !$config{confKey}, 'no virtual RP' );
    }

    $ta_entity_config_jwt = $saved_ta;

    for my $jwks ( 'abc', [1] ) {
        $rp_entity_config_jwt = encode_jwt(
            payload => to_json( { %$rp_entity_config_payload, jwks => $jwks } ),
            alg           => 'RS256',
            key           => $rp_pk,
            extra_headers => { typ => 'entity-statement+jwt', kid => 'rp-fed-key-1' },
        );
        my %config;
        my $ok = eval {
            $plugin->resolveRPFromFederation( undef, $rp_entity_id, \%config );
            1;
        };
        ok( $ok, 'no die' ) or diag $@;
        ok( !$config{confKey}, 'no virtual RP for a malformed leaf jwks' );
    }

    $rp_entity_config_jwt = $saved_rp;

    $ta_sub_statement_jwt = encode_jwt(
        payload => to_json(
            { %$ta_sub_statement_payload, metadata_policy => 'abc' }
        ),
        alg           => 'RS256',
        key           => \$ta_private_key,
        extra_headers => { typ => 'entity-statement+jwt', kid => 'ta-key-1' },
    );
    my %config;
    my $ok = eval {
        $plugin->resolveRPFromFederation( undef, $rp_entity_id, \%config );
        1;
    };
    ok( $ok, 'no die for a scalar metadata_policy' ) or diag $@;
    ok( !$config{confKey}, 'no virtual RP for a scalar metadata_policy' );

    $ta_sub_statement_jwt = $saved_sub;
};

subtest 'a policy operand that is not a list refuses the entity' => sub {
    my $saved = $ta_sub_statement_jwt;

    for my $operator (qw(one_of subset_of superset_of add)) {
        $ta_sub_statement_jwt = encode_jwt(
            payload => to_json( {
                    %$ta_sub_statement_payload,
                    metadata_policy => {
                        openid_relying_party => {
                            response_types => { $operator => 'scalar' },
                        },
                    },
            } ),
            alg           => 'RS256',
            key           => \$ta_private_key,
            extra_headers => { typ => 'entity-statement+jwt', kid => 'ta-key-1' },
        );
        my %config;
        my $ok = eval {
            $plugin->resolveRPFromFederation( undef, $rp_entity_id, \%config );
            1;
        };
        ok( $ok, "$operator: no die" ) or diag $@;
        ok( !$config{confKey}, "$operator: no virtual RP" );
    }

    $ta_sub_statement_jwt = $saved;
};

subtest 'a valid metadata policy is applied' => sub {
    my $saved = $ta_sub_statement_jwt;
    $ta_sub_statement_jwt = encode_jwt(
        payload => to_json( {
                %$ta_sub_statement_payload,
                metadata_policy => {
                    openid_relying_party => {
                        client_name => { value => 'Policy Name' },
                        grant_types => { add => ['refresh_token'] },
                    },
                },
        } ),
        alg           => 'RS256',
        key           => \$ta_private_key,
        extra_headers => { typ => 'entity-statement+jwt', kid => 'ta-key-1' },
    );

    my %config;
    my $ok = eval {
        $plugin->resolveRPFromFederation( undef, $rp_entity_id, \%config );
        1;
    };
    ok( $ok, 'no die' ) or diag $@;
    ok( $config{confKey}, 'virtual RP built' );
    is( $config{options}->{oidcRPMetaDataOptionsDisplayName},
        'Policy Name', 'value operator applied' );
    is( $config{options}->{oidcRPMetaDataOptionsAllowOffline},
        1, 'add operator applied' );

    $ta_sub_statement_jwt = $saved;
};

subtest 'an essential policy claim that is missing refuses the entity' => sub {
    my $saved = $ta_sub_statement_jwt;
    $ta_sub_statement_jwt = encode_jwt(
        payload => to_json( {
                %$ta_sub_statement_payload,
                metadata_policy => {
                    openid_relying_party => {
                        missing_claim => { essential => 1 },
                    },
                },
        } ),
        alg           => 'RS256',
        key           => \$ta_private_key,
        extra_headers => { typ => 'entity-statement+jwt', kid => 'ta-key-1' },
    );

    my %config;
    my $ok = eval {
        $plugin->resolveRPFromFederation( undef, $rp_entity_id, \%config );
        1;
    };
    ok( $ok, 'no die' ) or diag $@;
    ok( !$config{confKey}, 'no virtual RP' );

    $ta_sub_statement_jwt = $saved;
};

subtest 'RP metadata of the wrong JSON type gives no RP and no die' => sub {
    my $saved = $rp_entity_config_jwt;
    my $meta  = $rp_entity_config_payload->{metadata}{openid_relying_party};

    for my $rp_meta (
        { %$meta, redirect_uris  => 'http://x/' },
        { %$meta, response_types => 'code' },
        { %$meta, grant_types    => 'authorization_code' },
        'not an object',
      )
    {
        $rp_entity_config_jwt = encode_jwt(
            payload => to_json( {
                    %$rp_entity_config_payload,
                    metadata => { openid_relying_party => $rp_meta },
            } ),
            alg           => 'RS256',
            key           => $rp_pk,
            extra_headers => { typ => 'entity-statement+jwt', kid => 'rp-fed-key-1' },
        );
        my %config;
        my $ok = eval {
            $plugin->resolveRPFromFederation( undef, $rp_entity_id, \%config );
            1;
        };
        ok( $ok, 'no die' ) or diag $@;
        ok( !$config{confKey}, 'no virtual RP' );
    }

    $rp_entity_config_jwt = $saved;
};

subtest 'policy violations refuse the entity' => sub {
    my $saved = $ta_sub_statement_jwt;

    for my $policy (
        { client_name => { one_of => ['Other'] } },
        { response_types => { superset_of => ['code', 'token'] } },
        { token_endpoint_auth_method => { one_of => ['private_key_jwt'] } },
      )
    {
        $ta_sub_statement_jwt = encode_jwt(
            payload => to_json( {
                    %$ta_sub_statement_payload,
                    metadata_policy => { openid_relying_party => $policy },
            } ),
            alg           => 'RS256',
            key           => \$ta_private_key,
            extra_headers => { typ => 'entity-statement+jwt', kid => 'ta-key-1' },
        );
        my %config;
        my $ok = eval {
            $plugin->resolveRPFromFederation( undef, $rp_entity_id, \%config );
            1;
        };
        ok( $ok, 'no die' ) or diag $@;
        ok( !$config{confKey}, 'no virtual RP' );
    }

    # A satisfied superset_of is still accepted.
    $ta_sub_statement_jwt = encode_jwt(
        payload => to_json( {
                %$ta_sub_statement_payload,
                metadata_policy => {
                    openid_relying_party => {
                        response_types => { superset_of => ['code'] },
                    },
                },
        } ),
        alg           => 'RS256',
        key           => \$ta_private_key,
        extra_headers => { typ => 'entity-statement+jwt', kid => 'ta-key-1' },
    );
    my %config;
    my $ok = eval {
        $plugin->resolveRPFromFederation( undef, $rp_entity_id, \%config );
        1;
    };
    ok( $ok, 'no die for a satisfied superset_of' ) or diag $@;
    ok( $config{confKey}, 'a satisfied superset_of builds the RP' );

    $ta_sub_statement_jwt = $saved;
};

subtest 'federation registration hook contract' => sub {
    my $req = bless { data => {} }, 't::FedRequest';
    my $rc = $plugin->federationRegistrationCheck(
        $req,
        {
            trust_chain                => 'ignored',
            client_id                  => $reg_entity_id,
            token_endpoint_auth_method => 'private_key_jwt',
        }
    );
    is( $rc, 0, 'a valid trust chain allows registration' );
    is( $req->data->{federationEntityId}, $reg_entity_id,
        'the entity id is stored for the response hook' );

    my $saved = $reg_entity_config_jwt;
    $reg_entity_config_jwt = 'not-a-jwt';
    my $bad = bless { data => {} }, 't::FedRequest';
    my $bad_rc = $plugin->federationRegistrationCheck(
        $bad,
        {
            trust_chain                => 'ignored',
            client_id                  => $reg_entity_id,
            token_endpoint_auth_method => 'private_key_jwt',
        }
    );
    isnt( $bad_rc, 0, 'an invalid trust chain is refused' );
    ok( !$bad->data->{federationEntityId}, 'nothing stored for an invalid chain' );

    $reg_entity_config_jwt = $saved;
};

{
    package t::FedRequest;
    sub data { return $_[0]->{data} ||= {} }
}

subtest 'trust chain statements are linked and time-bounded' => sub {
    my $saved_sub = $ta_sub_statement_jwt;

    for my $mutation (
        { iss => 'https://other.example.com' },
        { sub => 'https://other.example.com' },
        { exp => time - 10 },
      )
    {
        $ta_sub_statement_jwt = encode_jwt(
            payload => to_json(
                { %$ta_sub_statement_payload, %$mutation }
            ),
            alg           => 'RS256',
            key           => \$ta_private_key,
            extra_headers => { typ => 'entity-statement+jwt', kid => 'ta-key-1' },
        );
        my %config;
        my $ok = eval {
            $plugin->resolveRPFromFederation( undef, $rp_entity_id, \%config );
            1;
        };
        ok( $ok, 'no die' ) or diag $@;
        ok( !$config{confKey}, 'no virtual RP for ' . to_json($mutation) );
    }

    $ta_sub_statement_jwt = $saved_sub;

    # The leaf is not signed by the keys the superior vouched for.
    $ta_sub_statement_jwt = encode_jwt(
        payload => to_json( {
                %$ta_sub_statement_payload,
                jwks => { keys => [$ta_jwk] },
        } ),
        alg           => 'RS256',
        key           => \$ta_private_key,
        extra_headers => { typ => 'entity-statement+jwt', kid => 'ta-key-1' },
    );
    my %config;
    my $ok = eval {
        $plugin->resolveRPFromFederation( undef, $rp_entity_id, \%config );
        1;
    };
    ok( $ok, 'no die for an unvouched leaf' ) or diag $@;
    ok( !$config{confKey}, 'no virtual RP for an unvouched leaf' );
    $ta_sub_statement_jwt = $saved_sub;

    # A leaf without embedded jwks cannot be verified at all.
    my $saved_rp = $rp_entity_config_jwt;
    my %leaf     = %$rp_entity_config_payload;
    delete $leaf{jwks};
    $rp_entity_config_jwt = encode_jwt(
        payload       => to_json(\%leaf),
        alg           => 'RS256',
        key           => $rp_pk,
        extra_headers => { typ => 'entity-statement+jwt', kid => 'rp-fed-key-1' },
    );
    %config = ();
    $ok = eval {
        $plugin->resolveRPFromFederation( undef, $rp_entity_id, \%config );
        1;
    };
    ok( $ok, 'no die for a leaf without jwks' ) or diag $@;
    ok( !$config{confKey}, 'no virtual RP for a leaf without jwks' );
    $rp_entity_config_jwt = $saved_rp;
};

subtest 'configured trust anchor keys are enforced' => sub {
    my $saved_anchors = $plugin->trustAnchors;

    $plugin->trustAnchors(
        { $ta_entity_id => { jwks => { keys => [$rp_jwk] } } } );
    my %config;
    my $ok = eval {
        $plugin->resolveRPFromFederation( undef, $rp_entity_id, \%config );
        1;
    };
    ok( $ok, 'no die with a wrong anchor key' ) or diag $@;
    ok( !$config{confKey}, 'no virtual RP with a wrong anchor key' );

    $plugin->trustAnchors( { $ta_entity_id => { jwks => undef } } );
    %config = ();
    $ok = eval {
        $plugin->resolveRPFromFederation( undef, $rp_entity_id, \%config );
        1;
    };
    ok( $ok, 'no die without anchor keys' ) or diag $@;
    ok( !$config{confKey}, 'no virtual RP without anchor keys' );

    $plugin->trustAnchors($saved_anchors);
};

subtest 'entity identifiers must be https URLs without query or fragment' => sub {
    for my $entity_id (
        'http://rp-fed.example.com',
        'https://rp-fed.example.com/?x=1',
        'https://rp-fed.example.com/#frag',
      )
    {
        my %config;
        my $ok = eval {
            $plugin->resolveRPFromFederation( undef, $entity_id, \%config );
            1;
        };
        ok( $ok, 'no die' ) or diag $@;
        ok( !$config{confKey}, "no virtual RP for $entity_id" );
    }

    my $saved_rp = $rp_entity_config_jwt;
    $rp_entity_config_jwt = encode_jwt(
        payload => to_json( {
                %$rp_entity_config_payload,
                authority_hints => ['http://ta.example.com'],
        } ),
        alg           => 'RS256',
        key           => $rp_pk,
        extra_headers => { typ => 'entity-statement+jwt', kid => 'rp-fed-key-1' },
    );
    my %config;
    my $ok = eval {
        $plugin->resolveRPFromFederation( undef, $rp_entity_id, \%config );
        1;
    };
    ok( $ok, 'no die for an http authority hint' ) or diag $@;
    ok( !$config{confKey}, 'no virtual RP for an http authority hint' );
    $rp_entity_config_jwt = $saved_rp;

    my $saved_ta = $ta_entity_config_jwt;
    my %ta       = %$ta_entity_config_payload;
    my %metadata = %{ $ta_entity_config_payload->{metadata} };
    $metadata{federation_entity} = {
        %{ $ta_entity_config_payload->{metadata}->{federation_entity} },
        federation_fetch_endpoint => 'http://ta.example.com/federation_fetch',
    };
    $ta{metadata} = \%metadata;
    $ta_entity_config_jwt = encode_jwt(
        payload       => to_json(\%ta),
        alg           => 'RS256',
        key           => \$ta_private_key,
        extra_headers => { typ => 'entity-statement+jwt', kid => 'ta-key-1' },
    );
    %config = ();
    $ok = eval {
        $plugin->resolveRPFromFederation( undef, $rp_entity_id, \%config );
        1;
    };
    ok( $ok, 'no die for an http fetch endpoint' ) or diag $@;
    ok( !$config{confKey}, 'no virtual RP for an http fetch endpoint' );
    $ta_entity_config_jwt = $saved_ta;
};

subtest 'the subject is encoded in the fetch query' => sub {
    $last_fetch_sub = undef;
    my $jwt = $plugin->fetchSubordinateStatement(
        'https://ta.example.com/federation_fetch',
        'https://rp-fed.example.com/a&b',
        [$ta_jwk],
    );
    ok( $jwt, 'statement fetched' );
    is( $last_fetch_sub, 'https://rp-fed.example.com/a&b',
        'the subject arrives decoded exactly once' );
};

subtest 'trust chain resolutions are cached' => sub {
    my $conf      = $plugin->conf;
    my $saved_ttl = $conf->{oidcFederationCacheTTL};
    my $saved_sub = $ta_sub_statement_jwt;
    $conf->{oidcFederationCacheTTL} = 60;
    $plugin->_chainCache({});

    my %config;
    my $ok = eval {
        $plugin->resolveRPFromFederation( undef, $rp_entity_id, \%config );
        1;
    };
    ok( $ok, 'no die' ) or diag $@;
    ok( $config{confKey}, 'the first resolution builds the RP' );

    $ta_sub_statement_jwt = encode_jwt(
        payload => to_json( {
                %$ta_sub_statement_payload,
                sub => 'https://other.example.com',
        } ),
        alg           => 'RS256',
        key           => \$ta_private_key,
        extra_headers => { typ => 'entity-statement+jwt', kid => 'ta-key-1' },
    );
    %config = ();
    $ok = eval {
        $plugin->resolveRPFromFederation( undef, $rp_entity_id, \%config );
        1;
    };
    ok( $ok, 'no die with the cached chain' ) or diag $@;
    ok( $config{confKey}, 'the cached chain is reused' );

    $plugin->_chainCache({});
    %config = ();
    $ok = eval {
        $plugin->resolveRPFromFederation( undef, $rp_entity_id, \%config );
        1;
    };
    ok( $ok, 'no die without the cache' ) or diag $@;
    ok( !$config{confKey}, 'without the cache the invalid statement is refused' );

    $ta_sub_statement_jwt          = $saved_sub;
    $conf->{oidcFederationCacheTTL} = $saved_ttl;
    $plugin->_chainCache({});
};

subtest 'federation fetch guards' => sub {
    my @hints = map { "https://h$_.example.com" } 1 .. 10;
    is( scalar( $plugin->_candidateHints( \@hints ) ), 5,
        'authority hints are capped' );

    my $budget = { left => 3 };
    ok( $plugin->_consumeBudget( $budget, 2 ), 'budget available' );
    ok( !$plugin->_consumeBudget( $budget, 2 ), 'budget exhausted' );
};

{
    package t::FedLogger;
    sub new     { bless {}, shift }
    sub debug   { }
    sub info    { }
    sub notice  { }
    sub warn    { }
    sub error   { }

    package t::FedRole;
    use Mouse;
    has conf   => ( is => 'rw', default => sub { {} } );
    has logger => ( is => 'rw', default => sub { t::FedLogger->new } );
    has p      => ( is => 'rw', default => sub { {} } );
    with 'Lemonldap::NG::Portal::Lib::OpenIDFederation';
}

subtest 'default federation UA blocks private hosts' => sub {
    SKIP: {
        skip 'LWPx::ParanoidAgent not installed', 3
          unless eval { require LWPx::ParanoidAgent; 1 };

        my $role =
          t::FedRole->new( conf => { oidcFederationFetchTimeout => 1 } );
        my $ua = $role->ua;
        isa_ok( $ua, 'LWPx::ParanoidAgent' );
        for my $url ( 'https://127.0.0.1/', 'https://100.64.0.1/' ) {
            my $res = $ua->get($url);
            is( $res->code, 403, "$url is blocked" );
        }
    }
};

subtest 'a resolution deadline stops the walk' => sub {
    my $conf      = $plugin->conf;
    my $saved     = $conf->{oidcFederationResolutionTimeout};
    $conf->{oidcFederationResolutionTimeout} = 0;
    $plugin->_chainCache({});

    my %config;
    my $ok = eval {
        $plugin->resolveRPFromFederation( undef, $rp_entity_id, \%config );
        1;
    };
    ok( $ok, 'no die' ) or diag $@;
    ok( $config{confKey}, 'a zero timeout falls back to the default' );

    my $budget = { left => 3, deadline => time - 1 };
    ok( !$plugin->_consumeBudget( $budget, 1 ), 'the budget deadline is enforced' );

    $conf->{oidcFederationResolutionTimeout} = $saved;
    $plugin->_chainCache({});
};

subtest 'federated dynamic registration uses the chain metadata' => sub {
    my $body = to_json( {
            client_id                  => $reg_entity_id,
            trust_chain                => 'ignored',
            redirect_uris              => ['http://evil.example.com/cb'],
            token_endpoint_auth_method => 'private_key_jwt',
            jwks_uri                   => 'https://rp-reg.example.com/jwks.json',
    } );
    my $res = $op->_post(
        '/oauth2/register',
        IO::String->new($body),
        accept => 'application/json',
        type   => 'application/json',
        length => length($body),
    );
    is( $res->[0], 201, 'registration created' );
    my $json = from_json( $res->[2]->[0] );
    is( $json->{client_id}, $reg_entity_id, 'client_id is the entity ID' );
    ok( !$json->{client_secret}, 'no client secret is issued' );
    is_deeply( $json->{redirect_uris}, ['http://rp-reg.example.com/callback'],
        'the response advertises the chain redirect_uris' );

    my $confKey = $plugin->_federationConfKey($reg_entity_id);
    my $dyn =
      $op->p->loadedModules
      ->{'Lemonldap::NG::Portal::Plugins::OIDC::DynamicRegistration'};
    my $conf = $dyn->confAcc->getConf( { raw => 1, noCache => 1 } );
    my $opts = $conf->{oidcRPMetaDataOptions}->{$confKey};
    ok( $opts, 'the federated RP is saved' );
    is( $opts->{oidcRPMetaDataOptionsRedirectUris},
        'http://rp-reg.example.com/callback',
        'chain redirect_uris win over the request' );
    is( $opts->{oidcRPMetaDataOptionsAuthMethod},
        'private_key_jwt', 'private_key_jwt authentication' );
    is( $opts->{oidcRPMetaDataOptionsFederationEntityId},
        $reg_entity_id, 'entity ID stored' );
    my $stored_jwks = from_json( $opts->{oidcRPMetaDataOptionsJwks} || '{}' );
    ok( $stored_jwks->{keys}, 'entity jwks stored as a JWKS document' );
    is( $opts->{oidcRPMetaDataOptionsAllowOffline}, 1,
        'refresh_token grant from the chain is honoured' );
};

subtest 'a non-federated RP with the same client ID is not overwritten' => sub {
    my $oidc  = $plugin->oidc;
    my $saved = $oidc->rpOptions;
    my %opts  = %{ $saved || {} };
    $opts{rp_admin} = {
        oidcRPMetaDataOptionsClientID     => $reg_entity_id,
        oidcRPMetaDataOptionsRule         => '1',
        oidcRPMetaDataOptionsRedirectUris => 'http://admin.example.com/cb',
    };
    $oidc->rpOptions( \%opts );

    my $req = bless { data => {} }, 't::FedRequest';
    my $rc = $plugin->federationRegistrationCheck(
        $req,
        {
            trust_chain                => 'ignored',
            client_id                  => $reg_entity_id,
            token_endpoint_auth_method => 'private_key_jwt',
        }
    );
    isnt( $rc, 0, 'the conflicting registration is refused' );
    is( $oidc->rpOptions->{rp_admin}->{oidcRPMetaDataOptionsRule},
        '1', 'the admin RP is untouched' );

    # An admin RP may declare the federation entity ID for the list endpoint
    # without being a registration-created entry.
    %opts = %{ $saved || {} };
    $opts{rp_admin} = {
        oidcRPMetaDataOptionsClientID           => 'admin-client',
        oidcRPMetaDataOptionsFederationEntityId => $reg_entity_id,
        oidcRPMetaDataOptionsRule               => '1',
    };
    $oidc->rpOptions( \%opts );
    $req = bless { data => {} }, 't::FedRequest';
    $rc = $plugin->federationRegistrationCheck(
        $req,
        {
            trust_chain                => 'ignored',
            client_id                  => $reg_entity_id,
            token_endpoint_auth_method => 'private_key_jwt',
        }
    );
    isnt( $rc, 0, 'an admin RP declaring the entity ID is refused' );
    is( $oidc->rpOptions->{rp_admin}->{oidcRPMetaDataOptionsRule},
        '1', 'that admin RP is untouched' );

    $oidc->rpOptions($saved);
};

subtest 'federated registration refuses non-private_key_jwt requests' => sub {
    my $body = to_json( {
            client_id                  => $reg_entity_id,
            trust_chain                => 'ignored',
            redirect_uris              => ['http://rp-reg.example.com/callback'],
            token_endpoint_auth_method => 'none',
    } );
    my $res = $op->_post(
        '/oauth2/register',
        IO::String->new($body),
        accept => 'application/json',
        type   => 'application/json',
        length => length($body),
    );
    is( $res->[0], 400, 'a public federated client is refused' );
};

subtest 'federated registration refuses an unresolved chain' => sub {
    my $body = to_json( {
            client_id                  => 'https://unknown.example.com',
            trust_chain                => 'ignored',
            redirect_uris              => ['http://unknown.example.com/cb'],
            token_endpoint_auth_method => 'private_key_jwt',
            jwks_uri                   => 'https://unknown.example.com/jwks.json',
    } );
    my $res = $op->_post(
        '/oauth2/register',
        IO::String->new($body),
        accept => 'application/json',
        type   => 'application/json',
        length => length($body),
    );
    is( $res->[0], 400, 'an unknown entity is refused' );
};

subtest 'a non-https redirect_uri gives no RP (GHSA-f952)' => sub {
    my $saved = $rp_entity_config_jwt;
    my $meta  = $rp_entity_config_payload->{metadata}{openid_relying_party};

    # javascript: scheme, and non-loopback http, must both be refused on the
    # lazy path (only loopback http and https are accepted).
    for my $bad (
        ['javascript:alert(document.domain)'],
        ['http://rp-fed.example.com/callback'],
      )
    {
        $rp_entity_config_jwt = encode_jwt(
            payload => to_json( {
                    %$rp_entity_config_payload,
                    metadata => {
                        openid_relying_party =>
                          { %$meta, redirect_uris => $bad }
                    },
            } ),
            alg           => 'RS256',
            key           => $rp_pk,
            extra_headers =>
              { typ => 'entity-statement+jwt', kid => 'rp-fed-key-1' },
        );
        my %config;
        eval {
            $plugin->resolveRPFromFederation( undef, $rp_entity_id, \%config );
            1;
        } or diag $@;
        ok( !$config{confKey}, "no virtual RP for redirect_uri $bad->[0]" );
    }

    $rp_entity_config_jwt = $saved;
};

subtest 'federation confKey is injective and collisions refused (GHSA-55pg)' =>
  sub {

    # The sanitising substitution alone mapped these two entity IDs to one key
    isnt(
        $plugin->_federationConfKey('https://saas.example/t/acme.corp'),
        $plugin->_federationConfKey('https://saas.example/t/acme_corp'),
        'entity IDs that sanitise alike get distinct keys'
    );

    # An entry already occupying this entity's key, owned by another entity,
    # must not be overwritten by a lazy resolution.
    my $key = $plugin->_federationConfKey($rp_entity_id);
    local $plugin->oidc->rpOptions->{$key} = {
        oidcRPMetaDataOptionsClientID           => 'https://someone.else',
        oidcRPMetaDataOptionsFederationEntityId => 'https://someone.else',
    };
    my %config;
    eval {
        $plugin->resolveRPFromFederation( undef, $rp_entity_id, \%config );
        1;
    } or diag $@;
    ok( !$config{confKey},
        'lazy resolution refuses to overwrite a foreign confKey' );
  };

# GHSA-55pg regression: an RP registered before the key became injective
# lives under the legacy key, carrying its federation entity ID. Its
# re-registration must not be reported as a conflict with itself — the
# conflict check has to skip the entry _federatedRP would reuse, whichever
# key (legacy or injective) it sits under.
subtest 'a legacy federated entry is not a self-conflict (GHSA-55pg)' => sub {
    my $oidc   = $plugin->oidc;
    my $entity = 'https://legacy-fed.example.com';
    my $legacy = $plugin->_legacyFederationConfKey($entity);

    # A federated entry left under the legacy key by an older registration.
    local $oidc->rpOptions->{$legacy} = {
        oidcRPMetaDataOptionsClientID           => $entity,
        oidcRPMetaDataOptionsFederationEntityId => $entity,
        oidcRPMetaDataOptionsRedirectUris => 'https://legacy-fed.example.com/cb',
    };

    is( $plugin->_federatedRP($entity), $legacy,
        'the legacy entry is recognised as the federated RP' );
    ok( !$plugin->_federationRegistrationConflict($entity),
        're-registering an existing legacy federated RP is not a conflict' );

    # A foreign RP occupying the legacy key (not a federated entry for this
    # entity) must still be reported as a conflict.
    local $oidc->rpOptions->{$legacy} = {
        oidcRPMetaDataOptionsClientID           => $entity,
        oidcRPMetaDataOptionsFederationEntityId => 'https://foreign.example',
    };
    is( $plugin->_federationRegistrationConflict($entity), $legacy,
        'a foreign RP occupying the legacy key is still a conflict' );
};

# GHSA-55pg: the injective suffix must be wide enough to resist a birthday
# search (a 64-bit prefix was too short). The hash is the SHA-256 of the raw
# entity ID, kept to at least 128 bits (32 hex chars).
subtest 'the injective confKey suffix is at least 128 bits (GHSA-55pg)' => sub {
    my $key    = $plugin->_federationConfKey('https://hash.example.com');
    my ($hex)  = $key =~ /-([0-9a-f]+)\z/;
    ok( $hex, 'the key ends with a hex suffix' );
    ok( length($hex) >= 32, 'the hex suffix is at least 128 bits' )
      or diag("suffix length is " . length( $hex // '' ));
};

# Everything below shares these helpers
sub signedBy {
    my ( $payload, $who ) = @_;
    my ( $key, $kid ) =
        $who eq 'ta'  ? ( \$ta_private_key, 'ta-key-1' )
      : $who eq 'reg' ? ( $reg_pk, 'rp-reg-key-1' )
      :                 ( $rp_pk, 'rp-fed-key-1' );
    return encode_jwt(
        payload       => to_json( $payload, { utf8 => 1 } ),
        alg           => 'RS256',
        key           => $key,
        extra_headers => { typ => 'entity-statement+jwt', kid => $kid },
    );
}

# Metadata of an entity, stated by itself only
sub leafMetadata {
    my ( $payload, $who, %more ) = @_;
    my $meta = $payload->{metadata}->{openid_relying_party};
    return signedBy(
        {
            %$payload,
            metadata => { openid_relying_party => { %$meta, %more } }
        },
        $who
    );
}

# Statement of the anchor, without metadata
sub bareStatement {
    my ( $payload, %more ) = @_;
    my %copy = ( %$payload, %more );
    delete $copy{metadata} unless $more{metadata};
    return signedBy( \%copy, 'ta' );
}

sub lazyRP {
    my ($entity) = @_;
    my %config;
    $plugin->resolveRPFromFederation( undef, $entity, \%config );
    return \%config;
}

sub registerRP {
    my ( $entity, %more ) = @_;
    my $body = to_json( {
            client_id                  => $entity,
            trust_chain                => 'ignored',
            token_endpoint_auth_method => 'private_key_jwt',
            jwks_uri => 'https://rp-reg.example.com/jwks.json',
            %more,
    } );
    return $op->_post(
        '/oauth2/register',
        IO::String->new($body),
        accept => 'application/json',
        type   => 'application/json',
        length => length($body),
    );
}

my $confAcc = $op->p->loadedModules->{
    'Lemonldap::NG::Portal::Plugins::OIDC::DynamicRegistration'}->confAcc;
sub savedConf { return $confAcc->getConf( { raw => 1, noCache => 1 } ) }

# Save the configuration as the Manager does, after a change of all the
# options of one RP
sub saveRP {
    my ( $key, $options, %more ) = @_;
    my $conf = savedConf();
    if ($options) { $conf->{oidcRPMetaDataOptions}->{$key} = $options }
    else          { delete $conf->{oidcRPMetaDataOptions}->{$key} }
    $conf->{$_}->{$key} = $more{$_} for keys %more;
    ok( $confAcc->saveConf($conf) > 0, 'configuration saved' );
}

subtest 'registration never replaces what the core did not load' => sub {
    my $oidc  = $plugin->oidc;
    my $key   = $plugin->_federationConfKey($reg_entity_id);
    my $opts  = savedConf()->{oidcRPMetaDataOptions}->{$key};
    my %saved = %{ $oidc->rpOptions };
    ok( $opts, 'the RP was registered by a previous test' );

    # What the core does with an RP which is deactivated or not valid
    delete $oidc->rpOptions->{$key};

    my %admin = (
        %$opts,
        oidcRPMetaDataOptionsRule       => '$uid eq "french"',
        oidcRPMetaDataOptionsAuthnLevel => 5,
    );
    saveRP( $key, { %admin, oidcRPMetaDataOptionsActivation => 0 } );
    my $num = savedConf()->{cfgNum};
    is( registerRP($reg_entity_id)->[0], 400, 'deactivated RP: refused' );
    my $conf = savedConf();
    is( $conf->{cfgNum}, $num, 'nothing is saved' );
    is( $conf->{oidcRPMetaDataOptions}->{$key}
          ->{oidcRPMetaDataOptionsActivation},
        0, 'still deactivated' );

    # Same thing with the runtime list not reloaded yet
    $oidc->rpOptions->{$key} = {%admin};
    is( registerRP($reg_entity_id)->[0], 400, 'deactivated since the last load' );
    delete $oidc->rpOptions->{$key};

    # And if only the second hook sees it
    my $req = bless {
        data => {
            federationChain      => [$reg_entity_config_payload],
            federationEntityId   => $reg_entity_id,
            federationRpMetadata => $reg_metadata,
        }
      },
      't::FedRequest';
    isnt( $plugin->federationRegisterClient( $req, {}, {} ),
        0, 'the saving hook refuses it too' );

    # A rule that does not compile: the entry is not loaded either
    saveRP(
        $key,
        { %admin, oidcRPMetaDataOptionsRule => '$uid eq (' },
        oidcRPMetaDataExportedVars       => { mail => 'mail' },
        oidcRPMetaDataMacros             => { mymacro => '$uid' },
        oidcRPMetaDataScopeRules         => { myscope => '1' },
        oidcRPMetaDataOptionsExtraClaims => { myclaim => 'mail' },
    );
    is( registerRP($reg_entity_id)->[0], 201, 'RP not loaded: registered again' );
    $conf = savedConf();
    my $new = $conf->{oidcRPMetaDataOptions}->{$key};
    is( $new->{oidcRPMetaDataOptionsRule}, '$uid eq (', 'its rule is kept' );
    is( $new->{oidcRPMetaDataOptionsAuthnLevel}, 5, 'and its level' );
    is( $new->{oidcRPMetaDataOptionsClientID}, $reg_entity_id, 'client_id' );
    is_deeply( $conf->{oidcRPMetaDataExportedVars}->{$key},
        { mail => 'mail' }, 'exported variables kept' );

    # With the RP loaded, the core holds compiled code: it must not be saved
    saveRP( $key, \%admin );
    $oidc->rpOptions->{$key} = {%admin};
    local $oidc->rpMacros->{$key}     = { mymacro => sub { 1 } };
    local $oidc->rpScopeRules->{$key} = { myscope => sub { 1 } };
    is( registerRP($reg_entity_id)->[0], 201, 'RP loaded: registered again' );
    $conf = savedConf();
    is_deeply( $conf->{oidcRPMetaDataMacros}->{$key},
        { mymacro => '$uid' }, 'macros kept as they were' );
    is_deeply( $conf->{oidcRPMetaDataScopeRules}->{$key},
        { myscope => '1' }, 'scope rules kept as they were' );
    is_deeply( $conf->{oidcRPMetaDataOptionsExtraClaims}->{$key},
        { myclaim => 'mail' }, 'extra claims kept' );

    # What always comes from the registration, and what does not
    saveRP(
        $key,
        {
            %admin,
            oidcRPMetaDataOptionsClientID     => 'adminid',
            oidcRPMetaDataOptionsAllowOffline => 0,
            oidcRPMetaDataOptionsAuthMethod   => 'client_secret_post',
            oidcRPMetaDataOptionsClientSecret => 'secret',
            oidcRPMetaDataOptionsPublic       => 1,
            oidcRPMetaDataOptionsRequirePKCE  => 1,
        }
    );
    my $res = registerRP($reg_entity_id);
    is( $res->[0], 201, 'registered with another client_id' );
    is( from_json( $res->[2]->[0] )->{client_id},
        'adminid', 'which is given in the answer' );
    $new = savedConf()->{oidcRPMetaDataOptions}->{$key};
    is( $new->{oidcRPMetaDataOptionsClientID}, 'adminid', 'and kept' );
    is( $new->{oidcRPMetaDataOptionsRequirePKCE}, 1, 'PKCE kept' );
    is( $new->{oidcRPMetaDataOptionsAllowOffline}, 1, 'offline: replaced' );
    is( $new->{oidcRPMetaDataOptionsAuthMethod},
        'private_key_jwt', 'authentication method: replaced' );
    ok( !exists $new->{"oidcRPMetaDataOptions$_"}, "$_: removed" )
      for qw(ClientSecret Public);

    # RP configured by hand, which the core has not loaded
    saveRP( $key, undef );
    delete $oidc->rpOptions->{$key};
    for my $field (qw(ClientID FederationEntityId)) {
        my $conf = {
            oidcRPMetaDataOptionsClientID       => 'byhand',
            "oidcRPMetaDataOptions$field"       => $reg_entity_id,
            oidcRPMetaDataOptionsActivation     => 0,
        };
        saveRP( 'byhand', $conf );
        is( registerRP($reg_entity_id)->[0], 400, "same $field: refused" );
        ok( !savedConf()->{oidcRPMetaDataOptions}->{$key},
            'no second entry' );
    }
    saveRP( 'byhand', undef );

    # Without the configuration, nothing can be decided
    {
        no warnings 'redefine';
        local *Lemonldap::NG::Portal::Plugins::OpenIDFederation::_savedConf =
          sub { return };
        is( registerRP($reg_entity_id)->[0], 400, 'unreadable configuration' );
    }
    is( registerRP($reg_entity_id)->[0], 201, 'a new RP is still registered' );
    $oidc->rpOptions( \%saved );
};

subtest 'an RP that declares the entity ID is never doubled' => sub {
    ok( lazyRP($rp_entity_id)->{confKey}, 'control: resolved' );
    for my $activation ( 0, 1 ) {
        local $plugin->conf->{oidcRPMetaDataOptions}->{byhand} = {
            oidcRPMetaDataOptionsClientID           => 'byhand',
            oidcRPMetaDataOptionsFederationEntityId => $rp_entity_id,
            oidcRPMetaDataOptionsActivation         => $activation,
            oidcRPMetaDataOptionsRule               => '0',
        };
        ok( !lazyRP($rp_entity_id)->{confKey}, "Activation=$activation" );
    }
};

# Module for configPlaceHolderModules
{

    package t::Placeholder;
    our %values = ( entity => $reg_entity_id );
    sub replace { return $values{ $_[2] } }
    $INC{'t/Placeholder.pm'} = __FILE__;
}

subtest 'identifiers written with placeholders' => sub {
    my $oidc = $plugin->oidc;
    my $key  = $plugin->_federationConfKey($reg_entity_id);
    my %saved = %{ $oidc->rpOptions };
    delete $oidc->rpOptions->{$key};
    saveRP( $key, undef );
    my $acc = $plugin->confAcc;
    local $acc->{useServerEnv}             = 1;
    local $acc->{configPlaceHolderModules} = 'MYMOD=t::Placeholder';
    local $ENV{FEDRP}   = $reg_entity_id;
    local $ENV{FEDHOST} = 'rp-reg.example.com';
    local $ENV{FEDOFF}  = 0;
    delete local $ENV{FEDUNSET};

    # What the lazy path says, with everything else valid
    my $good = leafMetadata( $reg_entity_config_payload, 'reg',
        redirect_uris => ['https://rp-reg.example.com/cb'] );
    my $good_sub = bareStatement($reg_sub_statement_payload);
    my $refused  = sub {
        my ($name) = @_;
        is( registerRP($reg_entity_id)->[0], 400, "registration: $name" );
        ok( !savedConf()->{oidcRPMetaDataOptions}->{$key}, 'nothing saved' );
        ok( !lazyRP($reg_entity_id)->{confKey}, "lazy: $name" );
    };
    my $jwt     = $reg_entity_config_jwt;
    my $jwt_sub = $reg_sub_statement_jwt;
    $reg_entity_config_jwt = $good;
    $reg_sub_statement_jwt = $good_sub;
    ok( lazyRP($reg_entity_id)->{confKey}, 'control: resolved' );

    # Saved since the last reload, or in use with the expanded value: these
    # sources differ
    for my $value (
        '%SERVERENV:FEDRP%',             '%MYMOD:entity%',
        'https://%SERVERENV:FEDHOST%',   '%SERVERENV:FEDUNSET%',
        'https://%SERVERENV:FEDUNSET%/', '%MYMOD:unset%'
      )
    {
        for my $field (qw(ClientID FederationEntityId)) {
            my %byhand = (
                oidcRPMetaDataOptionsClientID => 'byhand',
                "oidcRPMetaDataOptions$field" => $value,
                oidcRPMetaDataOptionsRule     => '0',
            );
            saveRP( 'byhand', {%byhand} );
            $refused->("$field=$value");
            next if $value =~ /unset/i;

            my %expanded =
              ( %byhand, "oidcRPMetaDataOptions$field" => $reg_entity_id );
            {
                local $plugin->conf->{oidcRPMetaDataOptions}->{byhand} =
                  {%expanded};
                $refused->("$field=$value, in use");
            }
            local $oidc->rpOptions->{byhand} = {%expanded};
            $refused->("$field=$value, loaded");
        }
    }

    # An other entity, whose placeholder is known, changes nothing
    $ENV{FEDRP} = 'https://other.example.com';
    saveRP(
        'byhand',
        {
            oidcRPMetaDataOptionsClientID   => '%SERVERENV:FEDRP%',
            oidcRPMetaDataOptionsActivation => '%SERVERENV:FEDUNSET%',
        }
    );
    ok( lazyRP($reg_entity_id)->{confKey}, 'other entity: resolved' );
    is( registerRP($reg_entity_id)->[0], 201, 'other entity: registered' );
    saveRP( 'byhand', undef );

    # The client_id given to this RP by the administrator
    {
        my $opts = savedConf()->{oidcRPMetaDataOptions}->{$key};
        saveRP( $key,
            { %$opts, oidcRPMetaDataOptionsClientID => '%SERVERENV:FEDRP%' } );
        my $num = savedConf()->{cfgNum};
        my $res = registerRP($reg_entity_id);
        isnt( $res->[0], 201, 'its client_id is a placeholder: refused' );
        unlike( join( '', @{ $res->[2] } ), qr/FEDRP/, 'which is not told' );
        is( savedConf()->{cfgNum}, $num, 'nothing saved' );
        saveRP( $key, $opts );
    }

    # Activation too
    for my $value (qw(%SERVERENV:FEDOFF% %SERVERENV:FEDUNSET%)) {
        my $opts = savedConf()->{oidcRPMetaDataOptions}->{$key};
        saveRP( $key,
            { %$opts, oidcRPMetaDataOptionsActivation => $value } );
        is( registerRP($reg_entity_id)->[0], 400, "Activation=$value" );
        ok( !lazyRP($reg_entity_id)->{confKey}, 'lazy too' );
    }
    saveRP( $key, undef );
    is( registerRP($reg_entity_id)->[0], 201, 'registered again' );

    $reg_entity_config_jwt = $jwt;
    $reg_sub_statement_jwt = $jwt_sub;
    $oidc->rpOptions( \%saved );
};

subtest 'a lack of slot does not disconnect a resolved RP' => sub {
    my $oidc  = $plugin->oidc;
    my $id    = $rp_entity_id;
    my $good  = $rp_entity_config_jwt;
    my $reset = sub {
        delete $oidc->$_->{$id}
          for qw(config_is_loaded config_expires_at config_info);
    };
    my $later = sub { $oidc->config_expires_at->{$id} = time - 1 };
    my @slots;
    my $busy = sub {
        while ( my $slot = $plugin->_resolutionSlot ) { push @slots, $slot }
    };

    $reset->();
    $busy->();
    ok( !$oidc->getRP($id), 'new RP: refused' );
    @slots = ();
    $later->();
    my $key = $oidc->getRP($id);
    ok( $key, 'resolved' );
    my $options = { %{ $oidc->rpOptions->{$key} } };

    $busy->();
    $later->();
    is( $oidc->getRP($id), $key, 'after its hour: kept' );
    is_deeply( $oidc->rpOptions->{$key}, $options, 'with the same options' );
    cmp_ok( $oidc->config_expires_at->{$id}, '<=', time + 60, 'for a while' );
    $later->();
    is( $oidc->getRP($id), $key, 'and again' );
    cmp_ok( $plugin->_resolvedRPs->{$id}->{expire},
        '<=', time + 3600 + 900, 'the limit does not move' );

    {
        local $plugin->conf->{oidcRPMetaDataOptions}->{byhand} = {
            oidcRPMetaDataOptionsClientID           => 'byhand',
            oidcRPMetaDataOptionsFederationEntityId => $id,
          };
        my $saved = { %{ $plugin->_resolvedRPs->{$id} } };
        $later->();
        ok( !$oidc->getRP($id), 'declared by an RP: refused' );
        $plugin->_resolvedRPs->{$id} = $saved;
    }
    $plugin->_resolvedRPs->{$id}->{expire} = time - 1;
    $later->();
    ok( !$oidc->getRP($id), 'limit reached: refused' );

    @slots = ();
    $later->();
    ok( $oidc->getRP($id), 'free slot: resolved' );

    # A failure is an answer
    $rp_entity_config_jwt = 'broken';
    $later->();
    ok( !$oidc->getRP($id), 'failed resolution: refused' );
    $busy->();
    $later->();
    ok( !$oidc->getRP($id), 'and forgotten' );
    @slots = ();

    # Never beyond the statements
    $rp_entity_config_jwt =
      signedBy( { %$rp_entity_config_payload, exp => time + 100 }, 'rp' );
    $later->();
    ok( $oidc->getRP($id), 'short statement' );
    cmp_ok( $plugin->_resolvedRPs->{$id}->{expire},
        '<=', time + 100, 'limited by its end' );
    cmp_ok( $oidc->config_expires_at->{$id},
        '<=', time + 100, 'not kept for one hour' );

    # Still accepted, to allow for clocks that differ
    $rp_entity_config_jwt =
      signedBy( { %$rp_entity_config_payload, exp => time - 5 }, 'rp' );
    is( lazyRP($id)->{ttl}, 1, 'statement just expired' );

    $rp_entity_config_jwt = $good;
    $reset->();
};

subtest 'a failed resolution is not final for the core' => sub {
    my $oidc = $plugin->oidc;
    my $id   = 'https://rp-fed.example.com';
    delete $oidc->$_->{$id}
      for qw(config_is_loaded config_expires_at config_info);

    my $good = $rp_entity_config_jwt;
    $rp_entity_config_jwt = 'broken';
    ok( !$oidc->getRP($id), 'not resolved' );
    ok( $oidc->config_expires_at->{$id}, 'only for a while' );
    $rp_entity_config_jwt = $good;
    $oidc->config_expires_at->{$id} = time - 1;
    ok( $oidc->getRP($id), 'resolved later' );

    # An RP that leaves the federation
    $oidc->config_expires_at->{$id} = time - 1;
    $rp_entity_config_jwt = 'broken';
    ok( !$oidc->getRP($id), 'not resolved any more' );
    $oidc->config_expires_at->{$id} = time + 60;
    ok( !$oidc->getRP($id), 'and the old answer does not come back' );
    $rp_entity_config_jwt = $good;
    delete $oidc->$_->{$id}
      for qw(config_is_loaded config_expires_at config_info);
};

subtest 'one redirect URI stays one redirect URI' => sub {
    my $saved     = $rp_entity_config_jwt;
    my $saved_sub = $ta_sub_statement_jwt;
    my $reg       = $reg_entity_config_jwt;
    my $reg_sub   = $reg_sub_statement_jwt;
    $ta_sub_statement_jwt  = bareStatement($ta_sub_statement_payload);
    $reg_sub_statement_jwt = bareStatement($reg_sub_statement_payload);

    for my $sep ( ' ', "\t", "\n", "\r", "\f", "\x{0b}", "\x{85}", "\x{a0}",
        "\x{2003}", "\x{2028}", "\0", "\x7f" )
    {
        my $name = sprintf '%04x', ord $sep;
        for my $uri (
            "https://rp-fed.example.com/cb${sep}javascript:alert(1)",
            "https://rp-fed.example.com/cb${sep}http://evil.example/cb",
            "${sep}https://rp-fed.example.com/cb",
            "https://rp-fed.example.com/cb$sep",
          )
        {
            my %uris = ( redirect_uris => [$uri] );
            $rp_entity_config_jwt =
              leafMetadata( $rp_entity_config_payload, 'rp', %uris );
            ok( !lazyRP($rp_entity_id)->{confKey}, "lazy: $name" );
            $reg_entity_config_jwt =
              leafMetadata( $reg_entity_config_payload, 'reg', %uris );
            my $req = bless { data => {} }, 't::FedRequest';
            isnt(
                $plugin->federationRegistrationCheck(
                    $req,
                    {
                        trust_chain                => 1,
                        client_id                  => $reg_entity_id,
                        token_endpoint_auth_method => 'private_key_jwt',
                    }
                ),
                0,
                "registration: $name"
            );
        }
    }
    $rp_entity_config_jwt = leafMetadata(
        $rp_entity_config_payload,
        'rp',
        redirect_uris => [
            'https://rp-fed.example.com/cb', 'http://127.0.0.1:8080/cb'
        ]
    );
    is(
        lazyRP($rp_entity_id)->{options}->{oidcRPMetaDataOptionsRedirectUris},
        'https://rp-fed.example.com/cb http://127.0.0.1:8080/cb',
        'several usual URIs'
    );

    $rp_entity_config_jwt  = $saved;
    $ta_sub_statement_jwt  = $saved_sub;
    $reg_entity_config_jwt = $reg;
    $reg_sub_statement_jwt = $reg_sub;
};

subtest 'the superior decides on the metadata it states' => sub {
    my $saved     = $rp_entity_config_jwt;
    my $saved_sub = $ta_sub_statement_jwt;
    $rp_entity_config_jwt = leafMetadata(
        $rp_entity_config_payload, 'rp',
        redirect_uris => ['https://other.example.com/cb'],
        client_name   => 'Leaf name'
    );
    my $state = sub {
        my ( $metadata, %more ) = @_;
        $ta_sub_statement_jwt = bareStatement( $ta_sub_statement_payload,
            metadata => $metadata, %more );
        return lazyRP($rp_entity_id)->{options} || {};
    };
    my $uris = { redirect_uris => ['https://rp-fed.example.com/stated'] };
    my $options = $state->( { openid_relying_party => $uris } );
    is( $options->{oidcRPMetaDataOptionsRedirectUris},
        'https://rp-fed.example.com/stated', 'stated by the superior' );
    is( $options->{oidcRPMetaDataOptionsDisplayName},
        'Leaf name', 'not stated: value of the leaf' );
    $options = $state->(
        { openid_relying_party => { client_name => 'Stated' } },
        metadata_policy => {
            openid_relying_party => { client_name => { one_of => ['Stated'] } }
        }
    );
    is( $options->{oidcRPMetaDataOptionsDisplayName},
        'Stated', 'the policy applies to the stated value' );
    is_deeply( $state->( { federation_entity => {} } )
          ->{oidcRPMetaDataOptionsRedirectUris},
        'https://other.example.com/cb', 'other entity type: no effect' );
    is_deeply( $state->('abc'), {}, 'not an object: refused' );
    is_deeply( $state->( { openid_relying_party => ['abc'] } ),
        {}, 'type which is not an object: refused' );

    $rp_entity_config_jwt = $saved;
    $ta_sub_statement_jwt = $saved_sub;
};

subtest 'the displayed name holds no markup' => sub {
    my $saved     = $rp_entity_config_jwt;
    my $saved_sub = $ta_sub_statement_jwt;
    my $reg       = $reg_entity_config_jwt;
    my $reg_sub   = $reg_sub_statement_jwt;
    $ta_sub_statement_jwt  = bareStatement($ta_sub_statement_payload);
    $reg_sub_statement_jwt = bareStatement($reg_sub_statement_payload);
    my $key = $plugin->_federationConfKey($reg_entity_id);

    for my $case (
        [ 'x"><b>y</b>',         'x b y /b' ],
        [ '&lt;b&gt;',           'lt;b gt;' ],
        [ "a\nb\0c\x{202e}d",    'a b c d' ],
        [ '<>',                  undef ],
        [ "L'\x{c0}ge, Inc. (2)", "L'\x{c0}ge, Inc. (2)" ],
        [ "\x{65e5}\x{672c}",    "\x{65e5}\x{672c}" ],
      )
    {
        my ( $name, $expected ) = @$case;
        my $label = to_json( [$name], { ascii => 1 } );
        $rp_entity_config_jwt = leafMetadata( $rp_entity_config_payload, 'rp',
            client_name => $name );
        is( lazyRP($rp_entity_id)->{options}->{oidcRPMetaDataOptionsDisplayName},
            $expected // $rp_entity_id, "lazy: $label" );

        # LLNG < 3.0 fails to answer to a registration with these names
        next if ( $expected // '' ) =~ /[^\x00-\xff]/;

        $reg_entity_config_jwt =
          leafMetadata( $reg_entity_config_payload, 'reg',
            client_name => $name );
        my $res = registerRP($reg_entity_id);
        is( $res->[0], 201, 'registered' );
        my $shown = savedConf()->{oidcRPMetaDataOptions}->{$key}
          ->{oidcRPMetaDataOptionsDisplayName};
        is( $shown, $expected // $reg_entity_id, "registration: $label" );
    }

    # The path of the entity ID is chosen by the RP too
    unlike( $plugin->_displayName( undef, 'https://a.example/"><b>' ),
        qr/[<>"]/, 'entity ID' );
    is( $plugin->_displayName( '<', '>' ), 'Federated RP', 'nothing left' );

    # Placeholders are expanded when the configuration is loaded
    $reg_entity_config_jwt = leafMetadata( $reg_entity_config_payload, 'reg',
        access_token_signed_response_alg => '%SERVERENV:PATH%' );
    is( registerRP($reg_entity_id)->[0], 400, 'placeholder refused' );

    $rp_entity_config_jwt  = $saved;
    $ta_sub_statement_jwt  = $saved_sub;
    $reg_entity_config_jwt = $reg;
    $reg_sub_statement_jwt = $reg_sub;
};

subtest 'only the subordinates are published' => sub {
    my $fetch = sub {
        my $res = $op->_get( '/oauth2/federation_fetch',
            query => buildForm( { sub => $_[0] } ) );
        return $res->[0];
    };
    is( $fetch->('https://rp.example.com'), 200, 'declared entity ID' );
    is( $fetch->('rpid'), 404, 'client_id of an RP: unknown' );

    # An RP resolved by its own chain belongs to the superior that vouches for it
    my $config = lazyRP($rp_entity_id);
    ok( $plugin->oidc->load_rp(%$config), 'RP loaded by the core' );
    is( $fetch->($rp_entity_id), 404, 'RP resolved on the fly: unknown' );
    my $list =
      from_json( $op->_get('/oauth2/federation_list')->[2]->[0] );
    ok( !( grep { $_ eq $rp_entity_id } @$list ), 'and not listed' );
    delete $plugin->oidc->rpOptions->{ $config->{confKey} };
};

clean_sessions();
done_testing();
