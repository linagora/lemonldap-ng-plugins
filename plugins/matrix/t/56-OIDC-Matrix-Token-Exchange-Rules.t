use warnings;
use Test::More;
use strict;
use File::Find ();
use IO::String;
use LWP::UserAgent;
use LWP::Protocol::PSGI;
use MIME::Base64;
use URI::Escape;

BEGIN {
    require 't/test-lib.pm';
    require 't/oidc-lib.pm';
}

# What the plugins that resolve scopes see of the user
our @hookUsers;

# How the plugins refuse a refresh: '', 'error' or 'response'
our $refusal = '';
{

    package t::ScopeHook;
    use Mouse;
    extends 'Lemonldap::NG::Portal::Main::Plugin';
    use constant hook => {
        oidcResolveScope      => 'resolve',
        oidcGotOfflineRefresh => 'refresh',
    };

    sub refresh {
        my ( $self, $req ) = @_;
        return 0                                            if !$main::refusal;
        return Lemonldap::NG::Portal::Main::Constants::PE_ERROR()
          if $main::refusal eq 'error';
        $req->response(
            $self->p->sendJSONresponse(
                $req, { error => 'access_denied' },
                code => 403
            )
        );
        return Lemonldap::NG::Portal::Main::Constants::PE_SENDRESPONSE();
    }

    sub resolve {
        push @main::hookUsers, $_[1]->sessionInfo->{uid};
        return 0;
    }
    $INC{'t/ScopeHook.pm'} = __FILE__;
}

# m.org vouches for the user named by the token
LWP::Protocol::PSGI->register(
    sub {
        my $req = Plack::Request->new(@_);
        return [
            200,
            [],
            [
                JSON::to_json(
                    $req->path_info =~ m{/openid/userinfo$}
                    ? {
                        sub => '@' . $req->param('access_token') . ':m.org'
                      }
                    : { 'm.server' => 'host.m.org:678' }
                )
            ]
        ];
    }
);

sub rp {
    my ( $id, %opts ) = @_;
    return {
        oidcRPMetaDataOptionsClientID               => $id,
        oidcRPMetaDataOptionsClientSecret           => $id,
        oidcRPMetaDataOptionsAllowOffline           => 1,
        oidcRPMetaDataOptionsIDTokenSignAlg         => 'HS512',
        oidcRPMetaDataOptionsAccessTokenSignAlg     => 'RS512',
        oidcRPMetaDataOptionsAccessTokenJWT         => 1,
        oidcRPMetaDataOptionsBypassConsent          => 1,
        oidcRPMetaDataOptionsRedirectUris           => 'http://test/',
        oidcRPMetaDataOptionsTokenXAuthorizedMatrix => 'm.org',
        oidcRPMetaDataOptionsTokenXAuthorizedRP     => 'caller',
        %opts,
    };
}

my $op = LLNG::Manager::Test->new( {
        ini => {
            domain                          => 'op.com',
            portal                          => 'http://auth.op.com',
            authentication                  => 'Demo',
            userDB                          => 'Same',
            groups                          => { frenchies => '$uid eq "french"' },
            macros                          => {
                _whatToTrace => '$uid',
                isDwho       => '$uid eq "dwho"',
            },
            customPlugins => 't::ScopeHook,::Plugins::MatrixTokenExchange',
            issuerDBOpenIDConnectActivation => 1,
            oidcRPMetaDataExportedVars      => {
                map { $_ => { name => 'cn' } }
                  qw(caller target grant level none open pub nooffline rota)
            },
            oidcRPMetaDataOptions => {

                # Denied to everyone: only the rule of the target counts
                caller => rp( 'caller', oidcRPMetaDataOptionsRule => 0 ),
                target => rp(
                    'target',
                    oidcRPMetaDataOptionsRule =>
                      'inGroup("frenchies") or $isDwho',
                ),
                grant => rp(
                    'grant',
                    oidcRPMetaDataOptionsRule =>
                      '$_oidc_grant_type ne "tokenexchange"',
                ),
                level => rp(
                    'level', oidcRPMetaDataOptionsRule => '$authenticationLevel > 1'
                ),
                none => rp('none'),

                # Accepts everyone, but may not ask for the others
                open      => rp('open'),
                rota      => rp(
                    'rota', oidcRPMetaDataOptionsRefreshTokenRotation => 1
                ),
                nooffline => rp(
                    'nooffline', oidcRPMetaDataOptionsAllowOffline => 0
                ),
                pub  => rp(
                    'pub',
                    oidcRPMetaDataOptionsPublic                 => 1,
                    oidcRPMetaDataOptionsTokenXAuthorizedMatrix => '',
                ),
            },
            oidcRPMetaDataScopeRules => {
                target => {
                    admin => '$requested and $uid eq "dwho"',
                    read  => '$requested',
                    auto  => '$uid eq "french"',
                },
                none => { openid => 0 },
            },
            oidcServicePrivateKeySig => oidc_key_op_private_sig,
            oidcServicePublicKeySig  => oidc_cert_op_public_sig,
        }
    }
);
$op->p->loadedModules->{'Lemonldap::NG::Portal::Plugins::MatrixTokenExchange'}
  ->paranoidUa( LWP::UserAgent->new );

# Parameters are a list, some may be repeated
sub token {
    my ( $client, @params ) = @_;
    my @query;
    while ( my ( $k, $v ) = splice @params, 0, 2 ) {
        push @query, uri_escape($k) . '=' . uri_escape($v);
    }
    my $query = join '&', @query;
    return $op->_post(
        '/oauth2/token', IO::String->new($query),
        accept => 'application/json',
        length => length($query),
        custom => {
            HTTP_AUTHORIZATION => 'Basic ' . encode_base64("$client:$client"),
        }
    );
}

sub exchange {
    my ( $client, $user, @params ) = @_;
    my %given = @params;
    return token(
        $client,
        grant_type => 'urn:ietf:params:oauth:grant-type:token-exchange',
        ( exists $given{client_id} ? () : ( client_id => $client ) ),
        subject_token  => $user,
        subject_issuer => 'm.org',
        @params,
    );
}

sub scopeOf {
    my ($json) = @_;
    return join ' ',
      sort split / /, expectJWT( $json->{access_token} )->{scope};
}

sub refused {
    my ( $res, $error, $name ) = @_;
    is( $res->[0], 400, "$name: refused" );
    my $json = JSON::from_json( $res->[2]->[0] );
    is( $json->{error}, $error, "$name: $error" );
    ok( !$json->{$_}, "$name: no $_" )
      foreach qw(access_token refresh_token id_token);
}

# Access rule of the target, with groups and macros
foreach my $user (qw(french dwho)) {
    foreach my $client (qw(target caller)) {
        my $json = expectJSON(
            exchange(
                $client, $user,
                audience => 'target',
                scope    => 'openid read'
            )
        );
        ok( $json->{access_token}, "$user gets a token from $client" );
        is( id_token_payload( $json->{id_token} )->{sub}, $user, 'its own' );
    }
}
foreach my $client (qw(target caller)) {
    refused( exchange( $client, 'rtyler', audience => 'target' ),
        'invalid_target', "rtyler from $client" );
}
refused( exchange( 'target', 'rtyler' ),
    'invalid_request', 'rtyler, no audience' );
refused( exchange( 'grant', 'french' ),
    'invalid_request', 'rule on the grant type' );

# Nobody logged in: the level is the one of the module of the portal (Demo: 1)
refused( exchange( 'level', 'french' ), 'invalid_request', 'rule on the level' );

# Scope rules of the target
my $json = expectJSON(
    exchange(
        'caller', 'french',
        audience => 'target',
        scope    => 'openid read admin'
    )
);
is( scopeOf($json), 'auto openid read', 'reserved scope removed' );

# The refresh token does not bring it back
$json = expectJSON(
    token(
        'target',
        grant_type    => 'refresh_token',
        refresh_token => $json->{refresh_token},
    )
);
is( scopeOf($json), 'auto openid read', 'nor after a refresh' );

$json = expectJSON(
    exchange(
        'caller', 'dwho',
        audience => 'target',
        scope    => 'openid read admin'
    )
);
is( scopeOf($json), 'admin openid read', 'reserved scope granted by its rule' );
is( scopeOf( expectJSON( exchange( 'target', 'dwho' ) ) ),
    'openid', 'default scope' );
refused( exchange( 'none', 'french', scope => 'openid' ),
    'invalid_scope', 'no scope left' );

refused( exchange( 'none', 'french', scope => '0' ),
    'invalid_scope', 'scope 0' );

refused( exchange( 'target', 'french', scope => "openid admin$_->[1]" ),
    'invalid_request', "reserved scope with a $_->[0]" )
  foreach [ 'no-break space', "\xA0" ], [ 'UTF-8 one', "\xC2\xA0" ],
  [ 'line separator', "\xE2\x80\xA8" ];

@hookUsers = ();
expectJSON( exchange( 'target', 'french' ) );
is_deeply( \@hookUsers, ['french'], 'scope hooks see the user, once' );

# The client_id of the request must be the client that authenticated
foreach my $other (qw(target pub)) {
    foreach my $user (qw(rtyler french)) {
        refused(
            exchange(
                'open', $user,
                client_id => $other,
                audience  => $other
            ),
            'invalid_request',
            "open as $other for $user"
        );
    }
}
refused( exchange( 'open', 'french', client_id => 'target' ),
    'invalid_request', 'foreign client_id without audience' );
$json = expectJSON(
    token(
        'open',
        grant_type     => 'urn:ietf:params:oauth:grant-type:token-exchange',
        subject_token  => 'french',
        subject_issuer => 'm.org',
        audience       => 'open',
    )
);
ok( $json->{access_token}, 'client_id may be omitted' );

# Repeated parameters
my $grant = 'urn:ietf:params:oauth:grant-type:token-exchange';
foreach my $field (
    [ scope        => 'openid admin' ],
    [ _user        => 'rtyler' ],
    [ _session_uid => 'rtyler' ]
  )
{
    refused(
        token(
            'caller',
            ( map { ( grant_type => $_ ) } 'x', @$field, 'y', $grant ),
            client_id      => 'caller',
            audience       => 'target',
            subject_token  => 'french',
            subject_issuer => 'm.org',
        ),
        'invalid_request',
        "$field->[0] in grant_type"
    );
}
foreach my $param (
    [ client_id            => 'caller' ],
    [ scope                => 'openid' ],
    [ subject_token        => 'french' ],
    [ subject_issuer       => 'm.org' ],
    [ subject_token_type   => 'urn:ietf:params:oauth:token-type:access_token' ],
    [ requested_token_type => 'urn:ietf:params:oauth:token-type:access_token' ],
  )
{
    my $res = token(
        'caller',
        grant_type     => $grant,
        subject_token  => 'french',
        subject_issuer => 'm.org',
        audience       => 'target',
        @$param, @$param,
    );
    refused( $res, 'invalid_request', "$param->[0] repeated" );
}

# Refresh tokens in the store and in the local cache: files of the temporary
# directory
sub refreshTokens {
    my $count = 0;
    File::Find::find(
        sub {
            return unless -f and open my $fh, '<', $_;
            local $/;
            $count++ if ( <$fh> // '' ) =~ /"_type" *: *"refresh_token"/;
        },
        $main::tmpDir
    );
    return $count;
}

# A refusal gives no refresh token and leaves none
my $before = refreshTokens();
ok( $before, 'refresh tokens are found in the store' );
refused( exchange( 'nooffline', 'french' ),
    'invalid_grant', 'offline access not allowed' );
is( refreshTokens(), $before, 'no refresh token left' );
foreach my $case (
    [ 'target', error    => 500, 'server_error' ],
    [ 'target', response => 403, 'access_denied' ],
    [ 'rota',   error    => 500, 'server_error' ],
    [ 'rota',   response => 403, 'access_denied' ],
  )
{
    my ( $client, $status, $error );
    ( $client, $refusal, $status, $error ) = @$case;

    # LLNG 2.24 leaves the rotated token of a refusal, which nobody gets
    next
      if $client eq 'rota'
      and Lemonldap::NG::Portal::Lib::OIDCTokenExchange->can('_grantedScope');

    my $res = exchange( $client, 'french' );

    # LLNG 2.20 replaces the response of a plugin by its own error
    ( $status, $error ) = ( 500, 'server_error' )
      if $res->[0] == 500
      and Lemonldap::NG::Portal::Lib::OIDCTokenExchange->VERSION eq '2.20.0';
    is( $res->[0], $status, "refused by a plugin ($refusal)" );
    my %headers = @{ $res->[1] };
    is( $headers{'Content-Length'},
        length $res->[2]->[0], 'right Content-Length' );
    is_deeply( JSON::from_json( $res->[2]->[0] ),
        { error => $error }, 'only the error is returned' );
    is( refreshTokens(), $before, 'no refresh token left' );
}
$refusal = '';
ok( expectJSON( exchange( 'target', 'french' ) )->{refresh_token},
    'refresh token without refusal' );
cmp_ok( refreshTokens(), '>', $before, 'and stored' );

# With rotation, the token returned is the one that works, and only once
$json = expectJSON( exchange( 'rota', 'french' ) );
my @refresh = (
    'rota',
    grant_type    => 'refresh_token',
    refresh_token => $json->{refresh_token}
);
ok( expectJSON( token(@refresh) )->{refresh_token}, 'token rotated' );
is( token(@refresh)->[0], 400, 'the first one is no longer accepted' );

# The cost must not grow faster than the request: no reading of all the
# parameters for each of them
{
    require Hash::MultiValue;
    my $reads = 0;
    no warnings 'redefine';
    my %orig = map { $_ => Hash::MultiValue->can($_) } qw(get_all keys flatten);
    local *Hash::MultiValue::get_all = sub { $reads++; $orig{get_all}->(@_) };
    local *Hash::MultiValue::keys    = sub { $reads++; $orig{keys}->(@_) };
    local *Hash::MultiValue::flatten = sub { $reads++; $orig{flatten}->(@_) };
    my @counts;
    foreach my $n ( 1, 500 ) {
        $reads = 0;
        expectJSON(
            exchange( 'target', 'french', map { ( "p$_" => 1 ) } 1 .. $n ) );
        push @counts, $reads;
    }
    cmp_ok( $counts[0], '>', 0, 'readings are counted' );
    is( $counts[1], $counts[0], 'as many readings with 500 parameters' );
}

clean_sessions();
done_testing();
