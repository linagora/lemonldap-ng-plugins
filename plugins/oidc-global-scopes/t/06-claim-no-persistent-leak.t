use warnings;
use strict;
use Test::More;
use IO::String;
use JSON;

BEGIN {
    require 't/test-lib.pm';
    require 't/oidc-lib.pm';
}

# GHSA-pj8g: when a global scope carries a claim the RP does not export, the
# hook must format it for THIS request only. It must not write the claim into
# the issuer's per-RP Exported Attributes map (rpAttributes), which is built at
# config load and lives for the whole worker: a persistent write makes the core
# release the claim to that RP on later requests and to users a per-RP scope
# rule refuses.

my $op = LLNG::Manager::Test->new( {
        ini => {
            logLevel                           => 'error',
            domain                             => 'idp.com',
            portal                             => 'http://auth.op.com/',
            authentication                     => 'Demo',
            userDB                             => 'Same',
            issuerDBOpenIDConnectActivation    => 1,
            oidcServiceAllowOnlyDeclaredScopes => 0,

            # A global scope whose claim `secret` is NOT in the RP's exports.
            oidcServiceGlobalExtraScopes  => { corporate => 'secret' },
            oidcServiceGlobalClaimMapping => { secret    => 'dept' },
            macros                        => { dept       => '"Engineering"' },

            # `rp` exports only `email`, never `secret`; `rp2` has no export
            # map at all, to check the fallback for an RP absent from
            # rpAttributes.
            oidcRPMetaDataExportedVars => { rp => { email => 'mail' } },
            oidcRPMetaDataOptions      => {
                rp => {
                    oidcRPMetaDataOptionsDisplayName           => "RP",
                    oidcRPMetaDataOptionsIDTokenExpiration     => 3600,
                    oidcRPMetaDataOptionsClientID              => "rpid",
                    oidcRPMetaDataOptionsIDTokenSignAlg        => "HS512",
                    oidcRPMetaDataOptionsClientSecret          => "rpid",
                    oidcRPMetaDataOptionsUserIDAttr            => "",
                    oidcRPMetaDataOptionsAccessTokenExpiration => 3600,
                    oidcRPMetaDataOptionsBypassConsent         => 1,
                    oidcRPMetaDataOptionsRedirectUris => 'http://rp.com/',
                },
                rp2 => {
                    oidcRPMetaDataOptionsDisplayName           => "RP2",
                    oidcRPMetaDataOptionsIDTokenExpiration     => 3600,
                    oidcRPMetaDataOptionsClientID              => "rp2id",
                    oidcRPMetaDataOptionsIDTokenSignAlg        => "HS512",
                    oidcRPMetaDataOptionsClientSecret          => "rp2id",
                    oidcRPMetaDataOptionsUserIDAttr            => "",
                    oidcRPMetaDataOptionsAccessTokenExpiration => 3600,
                    oidcRPMetaDataOptionsBypassConsent         => 1,
                    oidcRPMetaDataOptionsRedirectUris => 'http://rp2.com/',
                },
            },
            oidcServicePrivateKeySig => oidc_key_op_private_sig(),
            oidcServicePublicKeySig  => oidc_cert_op_public_sig(),
            customPlugins =>
              'Lemonldap::NG::Portal::Plugins::OIDCGlobalScopes',
        }
    }
);

my $query = "user=french&password=french";
my $res   = $op->_post(
    "/",
    IO::String->new($query),
    accept => 'text/html',
    length => length($query),
);
my $idpId = expectCookie($res);

my $code = codeAuthorize(
    $op, $idpId,
    {
        response_type => "code",
        scope         => "openid corporate",
        client_id     => "rpid",
        state         => "s",
        redirect_uri  => "http://rp.com/",
    }
);
my $json = expectJSON( codeGrant( $op, 'rpid', $code, "http://rp.com/" ) );

$res = $op->_post(
    "/oauth2/userinfo",
    IO::String->new(''),
    accept => 'application/json',
    length => 0,
    custom => { HTTP_AUTHORIZATION => "Bearer $json->{access_token}" },
);
$json = expectJSON($res);

# The legitimate request still gets the claim (the per-request fallback works).
is( $json->{secret}, 'Engineering',
    'the global-scope claim is released for the request that asked for it' );

# ...but the issuer's shared per-RP export map must be untouched.
my $plugin =
  $op->p->loadedModules->{'Lemonldap::NG::Portal::Plugins::OIDCGlobalScopes'};
ok( $plugin, 'plugin loaded' );
my $rpAttrs = $plugin->oidc->rpAttributes->{rp};
ok( !( $rpAttrs && defined $rpAttrs->{secret} ),
    'the claim was NOT written into the shared RP Exported Attributes' );

# An RP with no export map at all: the fallback must still release the claim
# for the request, and must not leave a lingering (even empty) entry in the
# shared rpAttributes map.
sub userinfo_for {
    my ( $rpname, $clientid, $redirect ) = @_;
    my $code = codeAuthorize(
        $op, $idpId,
        {
            response_type => "code",
            scope         => "openid corporate",
            client_id     => $clientid,
            state         => "s",
            redirect_uri  => $redirect,
        }
    );
    my $tok = expectJSON( codeGrant( $op, $clientid, $code, $redirect ) );
    my $r = $op->_post(
        "/oauth2/userinfo",
        IO::String->new(''),
        accept => 'application/json',
        length => 0,
        custom => { HTTP_AUTHORIZATION => "Bearer $tok->{access_token}" },
    );
    return expectJSON($r);
}

# (The core pre-creates an empty rpAttributes entry for every RP, so the test
# checks the claim is never written into it, not that the entry is absent.)
my $rp2Before = { %{ $plugin->oidc->rpAttributes->{rp2} || {} } };
my $j2 = userinfo_for( 'rp2', 'rp2id', 'http://rp2.com/' );
is( $j2->{secret}, 'Engineering',
    'the claim is released for an RP that exports nothing' );
my $rp2After = $plugin->oidc->rpAttributes->{rp2} || {};
ok( !defined $rp2After->{secret},
    'the claim was NOT written into that RP Exported Attributes' );
is_deeply( $rp2After, $rp2Before,
    'the shared export map for that RP is unchanged by the request' );

# With oidcServiceIgnoreScopeForClaims the core releases every attribute in
# rpAttributes->{rp} regardless of the granted scope. This is where a
# persistent write would be most visible: a later request, even without the
# global scope, would leak the claim. Prove it does not.
subtest 'no leak via oidcServiceIgnoreScopeForClaims' => sub {
    my $op2 = LLNG::Manager::Test->new( {
            ini => {
                logLevel                           => 'error',
                domain                             => 'idp.com',
                portal                             => 'http://auth.op.com/',
                authentication                     => 'Demo',
                userDB                             => 'Same',
                issuerDBOpenIDConnectActivation    => 1,
                oidcServiceAllowOnlyDeclaredScopes => 0,
                oidcServiceIgnoreScopeForClaims    => 1,
                oidcServiceGlobalExtraScopes  => { corporate => 'secret' },
                oidcServiceGlobalClaimMapping => { secret    => 'dept' },
                macros                        => { dept => '"Engineering"' },
                oidcRPMetaDataExportedVars => { rp => { email => 'mail' } },
                oidcRPMetaDataOptions      => {
                    rp => {
                        oidcRPMetaDataOptionsDisplayName       => "RP",
                        oidcRPMetaDataOptionsIDTokenExpiration => 3600,
                        oidcRPMetaDataOptionsClientID          => "rpid",
                        oidcRPMetaDataOptionsIDTokenSignAlg    => "HS512",
                        oidcRPMetaDataOptionsClientSecret      => "rpid",
                        oidcRPMetaDataOptionsUserIDAttr        => "",
                        oidcRPMetaDataOptionsAccessTokenExpiration => 3600,
                        oidcRPMetaDataOptionsBypassConsent         => 1,
                        oidcRPMetaDataOptionsRedirectUris => 'http://rp.com/',
                    },
                },
                oidcServicePrivateKeySig => oidc_key_op_private_sig(),
                oidcServicePublicKeySig  => oidc_cert_op_public_sig(),
                customPlugins =>
                  'Lemonldap::NG::Portal::Plugins::OIDCGlobalScopes',
            }
        }
    );

    my $q = "user=french&password=french";
    my $r = $op2->_post( "/", IO::String->new($q),
        accept => 'text/html', length => length($q) );
    my $sid = expectCookie($r);

    my $userinfo = sub {
        my ($scope) = @_;
        my $code = codeAuthorize(
            $op2, $sid,
            {
                response_type => "code",
                scope         => $scope,
                client_id     => "rpid",
                state         => "s",
                redirect_uri  => "http://rp.com/",
            }
        );
        my $tok =
          expectJSON( codeGrant( $op2, 'rpid', $code, "http://rp.com/" ) );
        my $res = $op2->_post(
            "/oauth2/userinfo",
            IO::String->new(''),
            accept => 'application/json',
            length => 0,
            custom => { HTTP_AUTHORIZATION => "Bearer $tok->{access_token}" },
        );
        return expectJSON($res);
    };

    # First a request WITH the global scope (triggers the fallback), then one
    # WITHOUT it: the claim must not survive into the second.
    is( $userinfo->("openid corporate")->{secret}, 'Engineering',
        'claim released when the global scope is granted' );
    ok( !exists $userinfo->("openid")->{secret},
        'claim does NOT leak into a later request without the global scope' );
};

clean_sessions();
done_testing();
