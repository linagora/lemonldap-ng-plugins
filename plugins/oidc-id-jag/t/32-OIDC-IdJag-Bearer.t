# Resource Authorization Server side of ID-JAG: consuming an assertion through
# the RFC 7523 JWT Bearer grant.
#
# The portal plays both roles here: it issues an ID-JAG for
# https://api.partner.com/ and is configured to accept assertions addressed to
# that identifier, signed by itself declared as a trusted provider.
use warnings;
use Test::More;
use strict;
use utf8;
use IO::String;
use POSIX ();
use MIME::Base64 qw/encode_base64 encode_base64url/;
use Crypt::JWT qw(decode_jwt encode_jwt);
use JSON;

BEGIN {
    require 't/test-lib.pm';
    require 't/oidc-lib.pm';
}

my $ID_JAG     = 'urn:ietf:params:oauth:token-type:id-jag';
my $JWT_BEARER = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
my $AUDIENCE   = 'https://api.partner.com/';
my $ISSUER     = 'http://auth.op.com/';

sub conf {
    my (%extra) = @_;
    return {
        ini => {
            domain                          => 'op.com',
            portal                          => $ISSUER,
            authentication                  => 'Demo',
            userDB                          => 'Same',
            customPlugins                   =>
              '::Plugins::OIDCGlobalScopes, '
              . '::Plugins::OIDCIdentityAssertionGrant, '
              . '::Plugins::OIDCIdentityAssertionGrantServer',
            issuerDBOpenIDConnectActivation => 1,
            oidcServiceIdJagAudience        => $AUDIENCE,
            oidcServiceGlobalExtraScopes    => { corporate => 'department' },
            oidcRPMetaDataExportedVars      => {
                rp  => { email => "mail", name => "cn" },
                rp2 => { email => "mail", name => "cn" },
            },
            oidcRPMetaDataOptions => {

                # Asks for the assertion, and presents it back
                rp => {
                    oidcRPMetaDataOptionsDisplayName      => "RP",
                    oidcRPMetaDataOptionsClientID         => "rpid",
                    oidcRPMetaDataOptionsClientSecret     => "rpid",
                    oidcRPMetaDataOptionsIDTokenSignAlg   => "HS512",
                    oidcRPMetaDataOptionsBypassConsent    => 1,
                    oidcRPMetaDataOptionsRefreshToken     => 1,
                    oidcRPMetaDataOptionsUserIDAttr       => "",
                    oidcRPMetaDataOptionsRedirectUris     => 'http://test/',
                    oidcRPMetaDataOptionsAllowIdJagGrant  => 1,
                    oidcRPMetaDataOptionsAllowIdJagBearer => 1,
                },

                # The resource, i.e. the audience of the assertion
                rp2 => {
                    oidcRPMetaDataOptionsDisplayName        => "RP2",
                    oidcRPMetaDataOptionsClientID           => "rpid2",
                    oidcRPMetaDataOptionsClientSecret       => "rpid2",
                    oidcRPMetaDataOptionsUserIDAttr         => "",
                    oidcRPMetaDataOptionsRedirectUris       => 'http://test/',
                    oidcRPMetaDataOptionsIdJagAudience      => $AUDIENCE,
                    oidcRPMetaDataOptionsTokenXAuthorizedRP => 'rp',
                },

                # Allowed to present an ID-JAG, but public
                rp4 => {
                    oidcRPMetaDataOptionsDisplayName       => "RP4",
                    oidcRPMetaDataOptionsClientID          => "rpid4",
                    oidcRPMetaDataOptionsPublic            => 1,
                    oidcRPMetaDataOptionsUserIDAttr        => "",
                    oidcRPMetaDataOptionsRedirectUris      => 'http://test/',
                    oidcRPMetaDataOptionsAllowIdJagBearer  => 1,
                },

                # Registered, but not allowed to present an ID-JAG
                rp3 => {
                    oidcRPMetaDataOptionsDisplayName   => "RP3",
                    oidcRPMetaDataOptionsClientID      => "rpid3",
                    oidcRPMetaDataOptionsClientSecret  => "rpid3",
                    oidcRPMetaDataOptionsUserIDAttr    => "",
                    oidcRPMetaDataOptionsRedirectUris  => 'http://test/',
                },
            },
            oidcServicePrivateKeySig => oidc_key_op_private_sig,
            oidcServicePublicKeySig  => oidc_cert_op_public_sig,
            %extra,
        }
    };
}

# 1. First portal: issue an assertion and collect our own JWKS / metadata
my $op = LLNG::Manager::Test->new( conf() );

my $jwks     = $op->_get('/oauth2/jwks')->[2]->[0];
my $metadata = $op->_get('/.well-known/openid-configuration')->[2]->[0];
ok( $jwks,     'Got our JWKS' );
ok( $metadata, 'Got our metadata' );

# A subject identifier carrying an LDAP-filter / userControl-breaking character
# must be refused before any backend lookup; this account would otherwise
# resolve (GHSA-gjp9).
require Lemonldap::NG::Portal::UserDB::Demo;
$Lemonldap::NG::Portal::UserDB::Demo::demoAccounts{'d*who'} = {
    uid  => 'd*who',
    cn   => 'Star',
    mail => 'star@op.com',
};

my $idpId = login( $op, "french" );
my $code  = codeAuthorize(
    $op, $idpId,
    {
        response_type => "code",
        scope         => "openid profile",
        client_id     => "rpid",
        state         => "af0ifjsldkj",
        redirect_uri  => "http://test/"
    }
);
my $tokens = expectJSON( codeGrant( $op, "rpid", $code, "http://test/" ) );
my $refresh_token = $tokens->{refresh_token};
ok( $refresh_token, 'Got a refresh token' );

my $assertion = expectJSON(
    tokenExchange(
        $op, 'rpid',
        requested_token_type => $ID_JAG,
        audience             => $AUDIENCE,
        subject_token        => $refresh_token,
        subject_token_type   =>
          'urn:ietf:params:oauth:token-type:refresh_token',
        scope => 'openid profile',
    )
)->{access_token};
ok( $assertion, 'Got an ID-JAG' );

# 2. Second portal: same configuration, plus ourselves as a trusted provider
my $ras = LLNG::Manager::Test->new(
    conf(
        oidcOPMetaDataJSON    => { self => $metadata },
        oidcOPMetaDataJWKS    => { self => $jwks },
        oidcOPMetaDataOptions => {
            self => {
                oidcOPMetaDataOptionsClientID          => 'unused',
                oidcOPMetaDataOptionsClientSecret      => 'unused',
                oidcOPMetaDataOptionsJWKSTimeout       => 0,
                oidcOPMetaDataOptionsAllowIdJagGrant   => 1,
            }
        },
    )
);

sub jwtBearer {
    my ( $portal, $clientid, %params ) = @_;
    my $query = buildForm( { grant_type => $JWT_BEARER, %params } );
    return $portal->_post(
        "/oauth2/token",
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
        custom => {
            HTTP_AUTHORIZATION => "Basic "
              . encode_base64("$clientid:$clientid"),
        },
    );
}

sub expectError {
    my ( $res, $error, $message ) = @_;
    is( $res->[0], 400, "$message is rejected" );
    my $json = eval { JSON::from_json( $res->[2]->[0] ) };
    is( $json->{error}, $error, "$message returns $error" );
}

subtest 'metadata advertises the JWT Bearer grant' => sub {
    my $md = expectJSON(
        $ras->_get(
            '/.well-known/openid-configuration',
            accept => 'application/json'
        )
    );
    ok( ( grep { $_ eq $JWT_BEARER } @{ $md->{grant_types_supported} } ),
        'jwt-bearer is advertised' );
};

subtest 'exchange an ID-JAG for an access token' => sub {
    my $json = expectJSON( jwtBearer( $ras, 'rpid', assertion => $assertion ) );

    ok( $json->{access_token}, 'Got an access token' );
    is( $json->{token_type}, 'Bearer', 'Correct token_type' );
    ok( $json->{expires_in} > 0, 'Has a lifetime' );
    is( $json->{scope}, 'openid profile', 'Correct scope' );

    # The token is usable: userinfo resolves the asserted subject
    my $res = $ras->_post(
        '/oauth2/userinfo',
        IO::String->new(''),
        length => 0,
        accept => 'application/json',
        custom => {
            HTTP_AUTHORIZATION => "Bearer " . $json->{access_token},
        },
    );
    my $userinfo = expectJSON($res);
    is( $userinfo->{sub}, 'french', 'Access token identifies the user' );
};

subtest 'an assertion cannot be replayed' => sub {
    expectError( jwtBearer( $ras, 'rpid', assertion => $assertion ),
        'invalid_grant', 'A second use of the same assertion' );
};

subtest 'scope is bounded by the assertion' => sub {
    my $a = expectJSON(
        tokenExchange(
            $op, 'rpid',
            requested_token_type => $ID_JAG,
            audience             => $AUDIENCE,
            subject_token        => $refresh_token,
            subject_token_type   =>
              'urn:ietf:params:oauth:token-type:refresh_token',
            scope => 'openid profile',
        )
    )->{access_token};

    my $json =
      expectJSON( jwtBearer( $ras, 'rpid', assertion => $a, scope => 'openid' ) );
    is( $json->{scope}, 'openid', 'Narrower scope is honoured' );
};

subtest 'a global scope outside the assertion is not re-added' => sub {
    my $a = expectJSON(
        tokenExchange(
            $op, 'rpid',
            requested_token_type => $ID_JAG,
            audience             => $AUDIENCE,
            subject_token        => $refresh_token,
            subject_token_type   =>
              'urn:ietf:params:oauth:token-type:refresh_token',
            scope => 'openid',
        )
    )->{access_token};

    # The assertion holds openid only: the client cannot add a global scope.
    my $json = expectJSON(
        jwtBearer( $ras, 'rpid', assertion => $a, scope => 'openid corporate' )
    );
    my %scope = map { $_ => 1 } split /\s+/, $json->{scope} // '';
    ok( !$scope{corporate}, 'the global scope is not re-added' );
    ok( $scope{openid},     'the assertion scope is granted' );
};

subtest 'errors' => sub {
    my $fresh = sub {
        return expectJSON(
            tokenExchange(
                $op, 'rpid',
                requested_token_type => $ID_JAG,
                audience             => $AUDIENCE,
                subject_token        => $refresh_token,
                subject_token_type   =>
                  'urn:ietf:params:oauth:token-type:refresh_token',
                scope => 'openid profile',
            )
        )->{access_token};
    };

    expectError( jwtBearer( $ras, 'rpid' ),
        'invalid_request', 'A request without assertion' );

    expectError( jwtBearer( $ras, 'rpid3', assertion => $fresh->() ),
        'unauthorized_client', 'A client without the JWT Bearer grant' );

    # A plain JWT, not an ID-JAG
    my $notIdJag = encode_jwt(
        payload => { iss => $ISSUER, aud => $AUDIENCE, exp => time + 300 },
        alg     => 'RS256',
        key     => \oidc_key_op_private_sig,
    );
    expectError( jwtBearer( $ras, 'rpid', assertion => $notIdJag ),
        'invalid_grant', 'A JWT without the ID-JAG type header' );

    # Right shape, but signed by nobody we trust
    my $foreign = encode_jwt(
        payload => {
            iss       => 'https://evil.example.com/',
            sub       => 'french',
            aud       => $AUDIENCE,
            client_id => 'rpid',
            jti       => 'forged-1',
            exp       => time + 300,
        },
        alg          => 'RS256',
        key          => \oidc_key_op_private_sig,
        extra_headers => { typ => 'oauth-id-jag+jwt' },
    );
    expectError( jwtBearer( $ras, 'rpid', assertion => $foreign ),
        'invalid_grant', 'An assertion from an unknown issuer' );

    # Correct issuer, but symmetric signature
    my $symmetric = encode_jwt(
        payload => {
            iss       => $ISSUER,
            sub       => 'french',
            aud       => $AUDIENCE,
            client_id => 'rpid',
            jti       => 'forged-2',
            exp       => time + 300,
        },
        alg           => 'HS256',
        key           => 'rpid',
        extra_headers => { typ => 'oauth-id-jag+jwt' },
    );
    expectError( jwtBearer( $ras, 'rpid', assertion => $symmetric ),
        'invalid_grant', 'A symmetrically signed assertion' );

    # Correctly signed by the trusted issuer, but the mapped subject carries a
    # userControl-breaking character: it must be refused before any backend
    # lookup, even though a matching directory entry exists (GHSA-gjp9).
    my $badSub = encode_jwt(
        payload => {
            iss       => $ISSUER,
            sub       => 'd*who',
            aud       => $AUDIENCE,
            client_id => 'rpid',
            jti       => 'badsub-1',
            exp       => time + 300,
        },
        alg           => 'RS256',
        key           => \oidc_key_op_private_sig,
        extra_headers => { typ => 'oauth-id-jag+jwt' },
    );
    expectError( jwtBearer( $ras, 'rpid', assertion => $badSub ),
        'invalid_grant', 'A subject rejected by userControl' );

    # Addressed to another audience
    my $otherAud = expectJSON(
        tokenExchange(
            $op, 'rpid',
            requested_token_type => $ID_JAG,
            audience             => $AUDIENCE,
            subject_token        => $refresh_token,
            subject_token_type   =>
              'urn:ietf:params:oauth:token-type:refresh_token',
        )
    )->{access_token};
    my $ras2 = LLNG::Manager::Test->new(
        conf(
            oidcServiceIdJagAudience => 'https://elsewhere.example.com/',
            oidcOPMetaDataJSON       => { self => $metadata },
            oidcOPMetaDataJWKS       => { self => $jwks },
            oidcOPMetaDataOptions    => {
                self => {
                    oidcOPMetaDataOptionsClientID        => 'unused',
                    oidcOPMetaDataOptionsClientSecret    => 'unused',
                    oidcOPMetaDataOptionsJWKSTimeout     => 0,
                    oidcOPMetaDataOptionsAllowIdJagGrant => 1,
                }
            },
        )
    );
    expectError( jwtBearer( $ras2, 'rpid', assertion => $otherAud ),
        'invalid_grant', 'An assertion addressed to another server' );
};

subtest 'a public client cannot redeem an assertion' => sub {

    # An ID-JAG is a bearer credential; a public client authenticates with
    # nothing but its client_id.
    my $a = expectJSON(
        tokenExchange(
            $op, 'rpid',
            requested_token_type => $ID_JAG,
            audience             => $AUDIENCE,
            subject_token        => $refresh_token,
            subject_token_type   =>
              'urn:ietf:params:oauth:token-type:refresh_token',
        )
    )->{access_token};
    expectError( jwtBearer( $ras, 'rpid4', assertion => $a ),
        'unauthorized_client', 'A public client' );
};

subtest 'an assertion without scope grants no scope' => sub {

    # "the provider granted no scope" must not be read as "anything goes".
    my $noScope = encode_jwt(
        payload => {
            iss       => $ISSUER,
            sub       => 'french',
            aud       => $AUDIENCE,
            client_id => 'rpid',
            jti       => 'no-scope-1',
            iat       => time,
            exp       => time + 300,
        },
        alg           => 'RS256',
        key           => \oidc_key_op_private_sig,
        extra_headers => { typ => 'oauth-id-jag+jwt' },
    );
    expectError(
        jwtBearer( $ras, 'rpid', assertion => $noScope, scope => 'admin' ),
        'invalid_scope', 'A scope-less assertion' );
};

subtest 'asserted authorization_details are filtered locally' => sub {
    my $withRar = encode_jwt(
        payload => {
            iss                   => $ISSUER,
            sub                   => 'french',
            aud                   => $AUDIENCE,
            client_id             => 'rpid',
            jti                   => 'rar-1',
            iat                   => time,
            exp                   => time + 300,
            scope                 => 'openid profile',
            authorization_details =>
              [ { type => 'payment_initiation', amount => '1000000' } ],
        },
        alg           => 'RS256',
        key           => \oidc_key_op_private_sig,
        extra_headers => { typ => 'oauth-id-jag+jwt' },
    );

    # rp declares no accepted type, so nothing survives
    my $json = expectJSON( jwtBearer( $ras, 'rpid', assertion => $withRar ) );
    ok( !$json->{authorization_details},
        'Details are dropped when the local RP declares no allowlist' );
};

my $assertionSeq = 0;

sub signedAssertion {
    my (%overrides) = @_;
    return encode_jwt(
        payload => {
            iss       => $ISSUER,
            sub       => 'french',
            aud       => $AUDIENCE,
            client_id => 'rpid',
            scope     => 'openid profile',
            jti       => 'claims-' . ++$assertionSeq,
            iat       => time,
            exp       => time + 300,
            %overrides,
        },
        alg           => 'RS256',
        key           => \oidc_key_op_private_sig,
        extra_headers => { typ => 'oauth-id-jag+jwt' },
    );
}

subtest 'an assertion that is not made of JSON objects is refused' => sub {
    my $goodHeader = encode_base64url('{"alg":"RS256","typ":"oauth-id-jag+jwt"}');
    my $goodBody   = encode_base64url('{"iss":"x"}');
    my $n          = 0;
    for my $jwt (
        encode_base64url('[1,2]') . ".$goodBody.sig",
        encode_base64url('"abc"') . ".$goodBody.sig",
        "$goodHeader." . encode_base64url('[1,2]') . '.sig',
        "$goodHeader." . encode_base64url('"abc"') . '.sig',
      )
    {
        my $res = eval { jwtBearer( $ras, 'rpid', assertion => $jwt ) };
        is( $@, '', "no die for malformed assertion " . ++$n );
        expectError( $res, 'invalid_grant',
            "Malformed assertion $n" );
    }
};

subtest 'a subject ID token that is not made of JSON objects is refused' => sub {
    my $bad = encode_base64url('[1,2]') . '.'
      . encode_base64url('{"iss":"x"}') . '.sig';
    my $res = eval {
        tokenExchange(
            $op, 'rpid',
            requested_token_type => $ID_JAG,
            audience             => $AUDIENCE,
            subject_token        => $bad,
            subject_token_type   =>
              'urn:ietf:params:oauth:token-type:id_token',
            scope => 'openid profile',
        );
    };
    is( $@, '', 'no die for a malformed subject ID token' );
    expectError( $res, 'invalid_grant', 'A malformed subject ID token' );
};

subtest 'a jti with a wide character does not die, and is used once' => sub {
    my $jwt = signedAssertion( jti => "\x{263a}-wide-1" );
    my $first = eval { jwtBearer( $ras, 'rpid', assertion => $jwt ) };
    is( $@, '', 'no die' );
    isnt( $first->[0], 500, 'no 500' );
    is( $first->[0], 200, 'accepted once' );

    my $second = eval { jwtBearer( $ras, 'rpid', assertion => $jwt ) };
    is( $@, '', 'no die on replay' );
    isnt( $second->[0], 200, 'not accepted twice' );
};

subtest 'exp, nbf and iat must be numbers' => sub {
    for my $bad (
        { exp => [ time + 300 ] },
        { exp => 'Inf' },
        { exp => '1e400' },
        { nbf => 'soon' },
        { iat => 'soon' },
      )
    {
        my $jwt = signedAssertion(%$bad);
        my $res = eval { jwtBearer( $ras, 'rpid', assertion => $jwt ) };
        is( $@, '', 'no die' );
        expectError( $res, 'invalid_grant',
            'A malformed date ' . to_json($bad) );
    }
};

subtest 'parallel presentations of an assertion give one token' => sub {
    my ( $rounds, %count ) = (10);
    foreach my $round ( 1 .. $rounds ) {
        my $jwt = signedAssertion( jti => "parallel-$round" );
        pipe( my $gate, my $open ) or die $!;
        my @children;
        foreach ( 1 .. 6 ) {
            pipe( my $in, my $out ) or die $!;
            my $pid = fork // die $!;
            unless ($pid) {
                close $open;
                sysread $gate, my $buf, 1;  # released when the parent closes it
                my $res = eval { jwtBearer( $ras, 'rpid', assertion => $jwt ) };
                syswrite $out, $res ? $res->[0] : "died: $@";
                POSIX::_exit(0);            # not the END blocks of the tests
            }
            close $out;
            push @children, [ $pid, $in ];
        }
        close $gate;
        close $open;
        my $won = 0;
        foreach (@children) {
            my ( $pid, $in ) = @$_;
            my $status = <$in>;
            waitpid $pid, 0;
            $won++ if $status eq '200';
        }
        $count{$won}++;
    }
    is_deeply( \%count, { 1 => $rounds }, 'One winner in every round' )
      or diag explain \%count;
};

subtest 'the `resource` of an assertion is not applied, and logged' => sub {
    my @logs;
    my $class = ref $ras->p->loadedModules->{
        'Lemonldap::NG::Portal::Plugins::OIDCIdentityAssertionGrantServer'}
      ->userLogger;
    my $aud = sub {
        my $jwt = signedAssertion(@_);
        no strict 'refs';
        no warnings 'redefine';
        local *{"${class}::notice"} = sub { push @logs, $_[1] };
        my $at =
          expectJSON( jwtBearer( $ras, 'rpid', assertion => $jwt ) )
          ->{access_token};
        return expectJSON( introspect( $ras, 'rpid', $at ) )->{aud};
    };
    my $plain = $aud->( jti => 'resource-1' );
    ok( !( grep { /`resource`/ } @logs ), 'Nothing logged without resource' );
    my $res = $aud->( jti => 'resource-2', resource => 'https://x.example/' );
    is_deeply( $res, $plain, 'Same audience' );
    is( scalar( grep { /`resource`/ } @logs ), 1, 'Logged' );
    ok( !( grep { /x\.example/ } @logs ), '... without its value' );
};

subtest 'a jti that is not a string is refused' => sub {
    for my $jti ( ['ref-1'], { id => 'ref-2' } ) {
        my $jwt = signedAssertion( jti => $jti );
        my $res = eval { jwtBearer( $ras, 'rpid', assertion => $jwt ) };
        is( $@, '', 'no die' );
        expectError( $res, 'invalid_grant',
            'A non-string jti ' . to_json($jti) );
    }
};

# Messages logged by $plugin during $code
sub logsOf {
    my ( $plugin, $code ) = @_;
    my ( @logs, %saved );
    no strict 'refs';
    no warnings 'redefine';
    foreach my $class ( map { ref $_ } $plugin->logger, $plugin->userLogger ) {
        foreach my $level (qw(debug info notice warn error)) {
            my $name = "${class}::$level";
            next if exists $saved{$name};
            $saved{$name} = $class->can($level);
            *{$name} = sub {
                push @logs, $_[1] if scalar(caller) eq ref $plugin;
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

subtest 'non-ASCII authorization_details' => sub {
    my $oidc =
      $ras->p->loadedModules->{'Lemonldap::NG::Portal::Issuer::OpenIDConnect'};
    local $oidc->rpOptions->{rp}
      ->{oidcRPMetaDataOptionsAuthorizationDetailsTypes} = 'payment_initiation';
    my $note = "\x{263a}\x{e9}";
    my $res  = jwtBearer(
        $ras, 'rpid',
        assertion => signedAssertion(
            authorization_details => [
                {
                    type => 'payment_initiation',
                    note => $note
                }
            ]
        )
    );
    is( $res->[0], 200, 'Accepted' );
    my $json = JSON->new->utf8->decode( $res->[2]->[0] );
    ok( $json->{authorization_details}->[0]->{note} eq $note, 'In the response' );
    my $data = $oidc->getAccessToken( $json->{access_token} )->data;
    my $stored = $data->{_rar_details};
    unlike( $stored, qr/[^\x00-\x7f]/, 'Stored as ASCII' );
    ok( from_json($stored)->[0]->{note} eq $note, '... with the same value' );
};

subtest 'log lines cannot be forged' => sub {
    my $plugin = $ras->p->loadedModules->{
        'Lemonldap::NG::Portal::Plugins::OIDCIdentityAssertionGrantServer'};
    my $jwt = sub {
        return join '.', map( { encode_base64url( to_json($_) ) } @_ ), 'sig';
    };
    my $typ = 'oauth-id-jag+jwt';
    my $bad = "x\nforged";
    foreach (
        [ typ => $jwt->( { alg => 'RS256', typ => $bad }, {} ) ],
        [ alg => $jwt->( { alg => "HS$bad", typ => $typ }, {} ) ],
        [ iss => $jwt->( { alg => 'RS256', typ => $typ }, { iss => $bad } ) ],
        [ sub => signedAssertion( sub => $bad ) ],
      )
    {
        my ( $name, $assertion ) = @$_;
        local $plugin->conf->{userControl} = '';
        expectError(
            expectOneLine(
                $plugin, $name,
                sub { jwtBearer( $ras, 'rpid', assertion => $assertion ) }
            ),
            'invalid_grant',
            $name
        );
    }
};

subtest 'Single use with Redis' => sub {
    # Its store overwrites the records: only SET NX is exclusive
    {
        package t::FakeRedis;
        our @ISA = ('Apache::Session::File');
        our ( %db, @args, $down );
        sub _getRedis { return bless {}, 't::FakeRedis::Connection' }

        package t::FakeRedis::Connection;
        sub set {
            my ( $self, $key, $value, @args ) = @_;
            die 'Connection refused' if $down;
            @t::FakeRedis::args = @args;
            return undef
              if exists $t::FakeRedis::db{$key} and grep { $_ eq 'NX' } @args;
            $t::FakeRedis::db{$key} = $value;
            return 'OK';
        }
    }
    require Apache::Session::File;
    my $plugin = $ras->p->loadedModules->{
        'Lemonldap::NG::Portal::Plugins::OIDCIdentityAssertionGrantServer'};
    local $plugin->conf->{oidcStorage}        = 't::FakeRedis';
    local $plugin->conf->{oidcStorageOptions} =
      $plugin->conf->{globalStorageOptions};
    ok( $plugin->_consumeJti( 'iss', "\x{263a}", 60 ), 'First one' );
    ok( !$plugin->_consumeJti( 'iss', "\x{263a}", 60 ), 'Not twice' );
    is_deeply( \@t::FakeRedis::args, [ 'EX', 61, 'NX' ], 'Expires' );
    my ($record) = values %t::FakeRedis::db;
    is( from_json($record)->{_session_kind},
        $plugin->oidc->sessionKind, 'Stored as a session' );
    local $t::FakeRedis::down = 1;
    ok( !$plugin->_consumeJti( 'iss', 'other', 60 ), 'Refused when Redis is down' );
};

clean_sessions();
done_testing();
