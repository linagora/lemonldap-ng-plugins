use warnings;
use Test::More;
use strict;

BEGIN {
    require 't/test-lib.pm';
    require 't/oidc-lib.pm';
}

# The response_mode chosen by the caller, or the error sent back to the client,
# must stay on one short line in the logs.
my $evil = "x\nforged\r\e[31m" . 'A' x 1000;
my $op   = LLNG::Manager::Test->new(
    {
        ini => {
            logLevel                              => 'error',
            domain                                => 'idp.com',
            portal                                => 'http://auth.op.com/',
            authentication                        => 'Demo',
            userDB                                => 'Same',
            issuerDBOpenIDConnectActivation       => 1,
            customPlugins                         => '::Plugins::OIDCJarm',
            oidcServiceAllowAuthorizationCodeFlow => 1,
            oidcRPMetaDataOptions                 => {
                rp => {
                    oidcRPMetaDataOptionsClientID     => 'rp',
                    oidcRPMetaDataOptionsClientSecret => 'secret',
                    oidcRPMetaDataOptionsRedirectUris => 'http://rp.com/',
                },
            },
            oidcServicePrivateKeySig => oidc_key_op_private_sig,
            oidcServicePublicKeySig  => oidc_cert_op_public_sig,
        },
    }
);
my $id = login( $op, 'french' );

subtest 'refused response_mode' => sub {
    logged(
        'JARM response_mode ',
        sub {
            authorize(
                $op, $id,
                {
                    response_type => 'code',
                    client_id     => 'rp',
                    scope         => 'openid',
                    redirect_uri  => 'http://rp.com/',
                    response_mode => "$evil.jwt",
                }
            );
        }
    );
};

subtest 'JARM required' => sub {
    my $jarm =
      $op->p->loadedModules->{'Lemonldap::NG::Portal::Plugins::OIDCJarm'};
    local $jarm->oidc->rpOptions->{rp}->{oidcRPMetaDataOptionsJarm} =
      'required';
    my $hook = $jarm->hook->{oidcGenerateAuthorizationResponse};
    logged(
        'JARM is required for RP rp',
        sub {
            $jarm->$hook( t::Req->new, { response_mode => $evil }, 'rp', {} );
        }
    );
};

clean_sessions();
done_testing();

{

    package t::Req;
    sub new  { return bless {}, shift }
    sub data { return $_[0] }
}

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
