use warnings;
use strict;
use Test::More;
use IO::String;
use File::Find;
use JSON;

BEGIN {
    require 't/test-lib.pm';
    require 't/oidc-lib.pm';
}

# Capture the audit log entries
my @audit;
{
    no warnings 'redefine';
    my $orig = \&Lemonldap::NG::Common::PSGI::auditLog;
    *Lemonldap::NG::Common::PSGI::auditLog = sub {
        my ( $self, $req, %info ) = @_;
        push @audit, \%info;
        goto &$orig;
    };
}

# The user may use the RP while his `type` attribute is not "revoked"
my $RULE = '$type ne "revoked"';

sub set_type {
    $Lemonldap::NG::Portal::UserDB::Demo::demoAccounts{french}->{type} = shift;
}

# Number of refresh token sessions in the OIDC session storage
sub refresh_sessions {
    my $n = 0;
    find(
        sub {
            return unless -f $_ and /^\w{64}$/;
            open my $fh, '<', $_ or return;
            local $/;
            my $c = <$fh>;
            $n++ if $c =~ /"_type":"refresh_token"/;
        },
        "$main::tmpDir/saml"
    );
    return $n;
}

sub op {
    my (%opt) = @_;
    my $rule = exists $opt{rule} ? $opt{rule} : $RULE;
    return LLNG::Manager::Test->new( {
            ini => {
                domain         => 'op.com',
                portal         => 'http://auth.op.com/',
                authentication => 'Demo',
                userDB         => 'Same',
                customPlugins  => '::Plugins::OIDCRefreshRule',
                ( $opt{macros} ? ( macros => $opt{macros} ) : () ),
                issuerDBOpenIDConnectActivation => 1,
                restSessionServer               => 1,
                refreshSessions                 => 1,
                exportedVars                    =>
                  { uid => 'uid', cn => 'cn', mail => 'mail', type => 'type' },
                ( $opt{hashed} ? ( hashedSessionStore => 1 ) : () ),
                %{ $opt{ini} || {} },
                oidcServiceAllowAuthorizationCodeFlow => 1,
                oidcServiceAllowOffline               => 1,
                oidcRPMetaDataExportedVars            => {
                    rp => { email => "mail", name => "cn" },
                },
                oidcRPMetaDataOptions => {
                    rp => {
                        oidcRPMetaDataOptionsDisplayName    => "RP",
                        oidcRPMetaDataOptionsClientID       => "rpid",
                        oidcRPMetaDataOptionsClientSecret   => "rpid",
                        oidcRPMetaDataOptionsIDTokenSignAlg => "HS512",
                        oidcRPMetaDataOptionsBypassConsent  => 1,
                        oidcRPMetaDataOptionsRedirectUris   =>
                          'http://client.com/',
                        oidcRPMetaDataOptionsAllowOffline => 1,
                        oidcRPMetaDataOptionsRefreshToken => 1,
                        (
                            defined $rule
                            ? ( oidcRPMetaDataOptionsRule => $rule )
                            : ()
                        ),
                        oidcRPMetaDataOptionsRefreshRule =>
                          ( exists $opt{option} ? $opt{option} : 1 ),
                        oidcRPMetaDataOptionsRefreshTokenRotation =>
                          ( $opt{rotation} ? 1 : 0 ),
                    },
                },
                oidcServicePrivateKeySig => oidc_key_op_private_sig,
                oidcServicePublicKeySig  => oidc_cert_op_public_sig,
            }
        }
    );
}

# Authorization code flow: returns the refresh token
sub get_refresh_token {
    my ( $op, $offline, $user ) = @_;
    my $id   = login( $op, $user || "french" );
    my $code = codeAuthorize(
        $op, $id,
        {
            response_type => "code",
            scope => "openid profile" . ( $offline ? " offline_access" : "" ),
            client_id    => "rpid",
            state        => "xyz",
            redirect_uri => "http://client.com/",
        }
    );
    my $json =
      expectJSON( codeGrant( $op, "rpid", $code, "http://client.com/" ) );
    ok( $json->{refresh_token}, "Got a refresh token" );
    return $json->{refresh_token};
}

# Refresh and return the new refresh token if rotated
sub refresh_ok {
    my ( $op, $rt, $msg ) = @_;
    my $json = expectJSON( refreshGrant( $op, "rpid", $rt ) );
    ok( $json->{access_token}, $msg );
    return $json->{refresh_token} || $rt;
}

sub refresh_refused {
    my ( $op, $rt, $msg ) = @_;
    note($msg);
    expectReject( refreshGrant( $op, "rpid", $rt ), 400, 'invalid_grant' );
}

# Refresh while the rule is true: with rotation the token must change
sub refresh_rotated {
    my ( $op, $rt, $opt ) = @_;
    my $new = refresh_ok( $op, $rt, 'Refresh works while the rule is true' );
    if ( $opt->{rotation} ) {
        isnt( $new, $rt, 'Rotation: the refresh token changed' );
    }
    else {
        is( $new, $rt, 'No rotation: same refresh token' );
    }
    return $new;
}

sub check_audit {
    my @e = grep { ( $_->{code} // '' ) eq 'ISSUER_OIDC_REFRESH_RULE_REJECTED' }
      @audit;
    is( scalar @e,     1,        'One audit log entry for the refusal' );
    is( $e[0]->{rp},   'rp',     'Audit entry: rp' )   if @e;
    is( $e[0]->{user}, 'french', 'Audit entry: user' ) if @e;
}

# The token no longer exists. Core before 2.24 answers "invalid_request"
# for an unknown token, 2.24 answers "invalid_grant" (RFC 6749 5.2).
sub refresh_gone {
    my ( $op, $rt, $msg ) = @_;
    my $res = refreshGrant( $op, "rpid", $rt );
    is( $res->[0], 400, "$msg: HTTP 400" );
    my $json = eval { from_json( $res->[2]->[0] ) } || {};
    like(
        $json->{error} // '',
        qr/^invalid_(?:grant|request)$/,
        "$msg: error is $json->{error}"
    );
}

# Ask the portal to read the user DB again for the sessions of "french"
sub refresh_sso_sessions {
    my ($op) = @_;
    my $q = '{"uid":"french"}';
    my $res;
    ok(
        $res = $op->_post(
            '/refreshsessions', IO::String->new($q),
            length => length($q),
            type   => 'application/json',
        ),
        'Call /refreshsessions'
    );
    expectOK($res);
    like( $res->[2]->[0], qr/"updated":[1-9]/, 'A session was updated' );
}

sub scenario_online {
    my (%opt) = @_;
    my $op = op(%opt);
    set_type('');
    my $base = refresh_sessions();
    my $rt   = get_refresh_token($op);
    is( refresh_sessions(), $base + 1, 'One refresh session' );
    $rt = refresh_rotated( $op, $rt, \%opt );

    set_type('revoked');
    $rt = refresh_ok( $op, $rt,
        'Still accepted before the SSO session is refreshed' );

    refresh_sso_sessions($op);
    @audit = ();
    refresh_refused( $op, $rt, 'Rule false: refresh refused' );
    check_audit();
    is( refresh_sessions(), $base,
        'No refresh session left in storage (no orphan)' );

    set_type('');
    refresh_sso_sessions($op);
    refresh_gone( $op, $rt, 'Right given back: the token is still gone' );
    is( refresh_sessions(), $base, 'Still no refresh session' );
}

sub scenario_offline {
    my (%opt) = @_;
    my $op = op(%opt);
    set_type('');
    my $base = refresh_sessions();
    my $rt   = get_refresh_token( $op, 1 );
    $rt = refresh_rotated( $op, $rt, \%opt );

    set_type('revoked');
    @audit = ();
    refresh_refused( $op, $rt, 'Rule false: refresh refused at once' );
    check_audit();
    is( refresh_sessions(), $base,
        'No refresh session left in storage (no orphan)' );

    set_type('');
    refresh_gone( $op, $rt, 'Right given back: the token is still gone' );
    is( refresh_sessions(), $base, 'Still no refresh session' );
}

subtest "Online: rule on a macro, attribute removed" => sub {
    my $op = op(
        rule   => '$typeMacro eq "ok"',
        macros => {
            _whatToTrace => 'lc($_user)',    # keep the default macro
            typeMacro    => '$type // ""',
        },
    );
    set_type('ok');
    my $base = refresh_sessions();
    my $rt   = get_refresh_token($op);
    $rt = refresh_ok( $op, $rt, 'Refresh works while the rule is true' );

    # The attribute is removed from the user: the macro gives ""
    delete $Lemonldap::NG::Portal::UserDB::Demo::demoAccounts{french}->{type};
    refresh_sso_sessions($op);
    refresh_refused( $op, $rt, 'Attribute removed: refresh refused' );
    is( refresh_sessions(), $base, 'No refresh session left' );
};

subtest "Online refresh token"   => sub { scenario_online() };
subtest "Offline refresh token"  => sub { scenario_offline() };
subtest "Online, with rotation"  => sub { scenario_online( rotation => 1 ) };
subtest "Offline, with rotation" => sub { scenario_offline( rotation => 1 ) };

subtest "hashedSessionStore" => sub {
    local $ENV{LLNG_HASHED_SESSION_STORE} = 1;
    for my $rotation ( 0, 1 ) {
        note("Online, rotation=$rotation");
        scenario_online( hashed => 1, rotation => $rotation );
        note("Offline, rotation=$rotation");
        scenario_offline( hashed => 1, rotation => $rotation );
    }
};

subtest "Option off: core does not check the rule at refresh" => sub {
    for my $offline ( 0, 1 ) {
        note( $offline ? "Offline" : "Online" );
        my $op = op( option => 0 );
        set_type('');
        my $base = refresh_sessions();
        my $rt   = get_refresh_token( $op, $offline );
        set_type('revoked');
        refresh_sso_sessions($op);
        $rt = refresh_ok( $op, $rt,
            'Refresh works although the rule is false (opt-in)' );
        is( refresh_sessions(), $base + 1, 'Refresh session kept' );
    }
};

subtest "Option on, RP without rule" => sub {
    for my $offline ( 0, 1 ) {
        note( $offline ? "Offline" : "Online" );
        my $op = op( rule => undef );
        set_type('');
        my $rt = get_refresh_token( $op, $offline );
        set_type('revoked');
        refresh_sso_sessions($op);
        refresh_ok( $op, $rt, 'Refresh works' );
    }
};

subtest "Rule using \$_oidc_grant_type" => sub {
    for my $offline ( 0, 1 ) {
        note( $offline ? "Offline" : "Online" );
        set_type('');

        # The refresh token was issued for the authorization code grant
        my $op = op( rule => '$_oidc_grant_type eq "authorizationcode"' );
        my $rt = get_refresh_token( $op, $offline );
        refresh_ok( $op, $rt, 'authorizationcode rule still true at refresh' );

        # The same rule combined with an attribute still refuses
        $op =
          op( rule => '$_oidc_grant_type eq "authorizationcode" and ' . $RULE );
        $rt = get_refresh_token( $op, $offline );
        set_type('revoked');
        refresh_sso_sessions($op) unless $offline;
        refresh_refused( $op, $rt, 'Attribute part false: refused' );
        set_type('');
    }
};

subtest "Grant type names: CIBA and token exchange URNs" => sub {
    my $rule = join ' or ',
      map { "\$_oidc_grant_type eq \"$_\"" }
      qw(authorizationcode ciba tokenexchange);
    for my $offline ( 0, 1 ) {
        note( $offline ? "Offline" : "Online" );
        set_type('');
        my $op = op( rule => $rule );
        my $oidc =
          $op->p->loadedModules->{
            'Lemonldap::NG::Portal::Issuer::OpenIDConnect'};
        for my $grant (
            'urn:openid:params:grant-type:ciba',
            'urn:ietf:params:oauth:grant-type:token-exchange',
            'authorizationcode',
          )
        {
            my $rt = get_refresh_token( $op, $offline );
            ok(
                $oidc->getRefreshToken($rt)->update( { grant_type => $grant } ),
                "Refresh session issued for $grant"
            );
            refresh_ok( $op, $rt, "The rule sees a known name for $grant" );
        }

        # An unknown value is passed as is
        my $rt = get_refresh_token( $op, $offline );
        $oidc->getRefreshToken($rt)->update( { grant_type => 'other' } );
        refresh_refused( $op, $rt, 'Unknown grant type: rule false' );
    }
};

subtest "Offline: attribute removed from the user database" => sub {
  SKIP: {
        eval { require DBI; require DBD::SQLite; 1 }
          or skip 'DBD::SQLite not found', 1;
        my $db  = tempdb();
        my $dbh = DBI->connect("dbi:SQLite:dbname=$db");
        $dbh->do('CREATE TABLE users (user text,password text,type text)');
        $dbh->do("INSERT INTO users VALUES ('dwho','dwho','ok')");
        my $op = op(
            rule => '$type eq "ok"',
            ini  => {
                authentication        => 'DBI',
                userDB                => 'Same',
                dbiAuthChain          => "dbi:SQLite:dbname=$db",
                dbiAuthUser           => '',
                dbiAuthPassword       => '',
                dbiAuthTable          => 'users',
                dbiAuthLoginCol       => 'user',
                dbiAuthPasswordCol    => 'password',
                dbiAuthPasswordHash   => '',
                dbiDynamicHashEnabled => 0,
                dbiExportedVars       => { uid => 'user', type => 'type' },
            }
        );
        my $base = refresh_sessions();
        my $rt   = get_refresh_token( $op, 1, 'dwho' );
        $rt = refresh_ok( $op, $rt, 'Refresh works while the attribute is ok' );

        # The column is NULL: the attribute is no longer returned
        $dbh->do('UPDATE users SET type = NULL');
        refresh_refused( $op, $rt, 'Attribute gone: refresh refused' );
        is( refresh_sessions(), $base, 'No refresh session left' );
    }
};

subtest "Rule failing at runtime" => sub {
    for my $jail ( 1, 0 ) {
        for my $offline ( 0, 1 ) {
            note( "useSafeJail=$jail, " . ( $offline ? "offline" : "online" ) );
            my $op = op(
                rule => '10 / $type > 1',
                ini  => { useSafeJail => $jail },
            );

            # Allowed first with a non-zero value, then a division by zero
            set_type(2);
            my $base = refresh_sessions();
            my $rt   = get_refresh_token( $op, $offline );
            $rt =
              refresh_ok( $op, $rt, 'Refresh works while the rule is true' );
            set_type(0);
            refresh_sso_sessions($op) unless $offline;
            refresh_refused( $op, $rt, 'Rule fails at runtime: refused' );
            is( refresh_sessions(), $base, 'No refresh session left' );
        }
    }
    set_type('');
};

subtest "Autoload condition" => sub {
    my $op = op( option => 1 );
    ok(
        Lemonldap::NG::Portal::Main::checkConf(
            $op->p->conf,
            'oidcRPMetaDataOptions/*/oidcRPMetaDataOptionsRefreshRule', 'or'
        ),
        'plugin.json autoload condition is true when an RP sets the option'
    );
    $op = op( option => 0 );
    ok(
        !Lemonldap::NG::Portal::Main::checkConf(
            $op->p->conf,
            'oidcRPMetaDataOptions/*/oidcRPMetaDataOptionsRefreshRule', 'or'
        ),
        '... and false when no RP sets it'
    );
};

clean_sessions();
done_testing();
