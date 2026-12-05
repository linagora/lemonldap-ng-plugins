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

            # The RP exports only `email`, never `secret`.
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

clean_sessions();
done_testing();
