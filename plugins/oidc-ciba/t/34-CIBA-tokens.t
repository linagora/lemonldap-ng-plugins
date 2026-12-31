use warnings;
use strict;
use Test::More;
use IO::String;
use JSON qw(from_json to_json);
use LWP::UserAgent;
use LWP::Protocol::PSGI;
use POSIX ();

# Kind of refresh token issued, and single use of an approved request

BEGIN {
    require 't/test-lib.pm';
    require 't/oidc-lib.pm';
}

LWP::Protocol::PSGI->register(
    sub { return [ 200, [ 'Content-Type' => 'application/json' ], ['{}'] ] } );

my $op   = op();
my $ciba = $op->p->loadedModules->{'Lemonldap::NG::Portal::Plugins::OIDCCIBA'};
my $oidc = $ciba->oidc;

sub post {
    my ( $path, $params, %args ) = @_;
    my $query = ref $params ? buildForm($params) : $params;
    return $op->_post(
        $path,
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
        %args,
    );
}

sub bcAuthorize {
    my ( $rp, $scope, %args ) = @_;
    return expectJSON(
        post(
            '/oauth2/bc-authorize',
            {
                client_id     => $rp,
                client_secret => $rp,
                scope         => $scope,
                login_hint    => 'dwho',
            },
            %args
        )
    );
}

sub callback {
    my ( $auth_req_id, $status ) = @_;
    return post(
        '/oauth2/ciba-callback',
        to_json( { auth_req_id => $auth_req_id, status => $status } ),
        type   => 'application/json',
        custom => { HTTP_AUTHORIZATION => 'Bearer callback_secret' },
    );
}

sub poll {
    my ( $rp, $auth_req_id ) = @_;
    return post(
        '/oauth2/token',
        {
            client_id     => $rp,
            client_secret => $rp,
            grant_type    => 'urn:openid:params:grant-type:ciba',
            auth_req_id   => $auth_req_id,
        }
    );
}

# Tokens, and a sub that ends the SSO session they come from
sub channel {
    my ( $rp, $scope ) = @_;
    my $id = bcAuthorize( $rp, $scope )->{auth_req_id};
    expectJSON( callback( $id, 'approved' ) );
    my $sid = $ciba->_getCibaSession($id)->{user_session_id};
    return ( expectJSON( poll( $rp, $id ) ),
        sub { $op->p->getApacheSession( $sid, kind => 'SSO' )->remove } );
}

sub direct {
    my ( $rp, $scope ) = @_;
    my $sid = login( $op, 'dwho' );
    return ( bcAuthorize( $rp, $scope, cookie => "lemonldap=$sid" ),
        sub { $op->logout($sid) } );
}

sub errorOf {
    my ($res) = @_;
    return eval { from_json( $res->[2]->[0] )->{error} } // '';
}

my %route = ( channel => \&channel, direct => \&direct );

foreach my $route ( sort keys %route ) {

    # Online: tied to the SSO session, with or without AllowOffline
    foreach (
        [ online  => 'openid profile' ],
        [ both    => 'openid profile' ],
        [ online  => 'openid profile offline_access' ],
        ( $route eq 'direct'
            ? [ consent => 'openid profile offline_access' ]
            : () ),
      )
    {
        my ( $rp, $scope ) = @$_;
        subtest "$route: online refresh token ($rp, $scope)" => sub {
            my ( $tokens, $end ) = $route{$route}->( $rp, $scope );
            my $rt = $tokens->{refresh_token};
            ok( $rt, 'Got a refresh token' ) or return;
            my $new = expectJSON( refreshGrant( $op, $rp, $rt ) );
            ok( $new->{access_token}, 'It works during the session' )
              or return;
            ok( id_token_payload( $new->{id_token} )->{auth_time},
                'The new ID token has an auth_time' );
            unlike(
                $oidc->getRefreshToken($rt)->data->{scope},
                qr/offline_access/,
                'offline_access is not a scope of the tokens'
            );
            $end->();
            my $res = refreshGrant( $op, $rp, $rt );
            is( $res->[0], 400, 'Refused after the session' );
            is( errorOf($res), 'invalid_grant', '... with invalid_grant' );
        };
    }

    # Offline: requested and allowed, whatever the online option
    foreach my $rp (qw(both offline)) {
        subtest "$route: offline refresh token ($rp)" => sub {
            my ( $tokens, $end ) =
              $route{$route}->( $rp, 'openid profile offline_access' );
            my $rt = $tokens->{refresh_token};
            ok( $rt, 'Got a refresh token' ) or return;
            $end->();
            my $new = expectJSON( refreshGrant( $op, $rp, $rt ) );
            ok( $new->{access_token}, 'It works after the session' );
            my $data = $oidc->getRefreshToken($rt)->data;
            unlike( $data->{scope}, qr/offline_access/,
                'offline_access is not a scope of the tokens' );
            cmp_ok(
                $data->{_utime} + $op->p->conf->{timeout},
                '>',
                time + 500000,
                'It has the lifetime of an offline token'
            );
        };
    }

    subtest "$route: no refresh token unless one of the options applies" =>
      sub {
        my ($tokens) = $route{$route}->( 'offline', 'openid profile' );
        ok( $tokens->{access_token},   'Got an access token' );
        ok( !$tokens->{refresh_token}, 'No refresh token' );
      };

    subtest "$route: the access token is tied to the session" => sub {
        my ( $tokens, $end ) = $route{$route}->( 'online', 'openid profile' );
        my $res = getUserinfo( $op, $tokens->{access_token} );
        is( $res->[0], 200, 'Accepted by /userinfo' );
        $end->();
        is( getUserinfo( $op, $tokens->{access_token} )->[0],
            401, 'Refused after the session' );
    };
}

# Run a callback between the read and the write of a poll
sub pollWith {
    my ( $id, $during ) = @_;
    my $class = 'Lemonldap::NG::Portal::Plugins::OIDCCIBA';
    my $orig  = $class->can('_getCibaSession');
    my $done;
    no strict 'refs';
    no warnings 'redefine';
    local *{"${class}::_getCibaSession"} = sub {
        my $data = $orig->(@_);
        $during->() unless $done++;
        return $data;
    };
    return poll( 'online', $id );
}

foreach my $status (qw(denied approved)) {
    subtest "A poll does not revert a decision ($status)" => sub {
        my $id  = bcAuthorize( 'online', 'openid' )->{auth_req_id};
        my $res = pollWith( $id, sub { expectJSON( callback( $id, $status ) ) }
        );
        is( errorOf($res), 'authorization_pending', 'The poll saw pending' );
        is( $ciba->_getCibaSession($id)->{status}, $status, 'Decision kept' );
        is( callback( $id, 'approved' )->[0], 400, 'It cannot change' );
        $res = poll( 'online', $id );
        is(
            $status eq 'denied' ? errorOf($res) : $res->[0],
            $status eq 'denied' ? 'access_denied' : 200,
            'The next poll gets it'
        );
    };
}

subtest 'Polling too fast' => sub {
    my $id = bcAuthorize( 'online', 'openid' )->{auth_req_id};
    is( errorOf( poll( 'online', $id ) ), 'authorization_pending', 'First' );
    is( errorOf( poll( 'online', $id ) ), 'slow_down',             'Second' );
};

subtest 'Decision recorded by another node' => sub {
    my $id = bcAuthorize( 'online', 'openid' )->{auth_req_id};
    poll( 'online', $id );

    # Not through the local cache of this node
    my $session = Lemonldap::NG::Common::Session->new( {
            $oidc->_storeOpts,
            hashStore => $op->p->conf->{hashedSessionStore},
            id        => $id,
        }
    );
    $session->update( { status => 'denied' } );
    is( errorOf( poll( 'online', $id ) ), 'access_denied', 'Seen here' );
};

# Run code in processes released together, return what they give
sub parallel {
    my @subs = @_;
    pipe( my $gate, my $open ) or die $!;
    my @out;
    foreach my $sub (@subs) {
        pipe( my $in, my $res ) or die $!;
        my $pid = fork // die $!;
        unless ($pid) {
            close $open;
            sysread $gate, my $buf, 1;    # released when the parent closes it
            my $value = eval { $sub->() } // "died: $@";
            syswrite $res, $value;
            POSIX::_exit(0);              # not the END blocks of the tests
        }
        close $res;
        push @out, [ $pid, $in ];
    }
    close $gate;
    close $open;
    return map {
        my ( $pid, $in ) = @$_;
        my $value = do { local $/; <$in> };
        waitpid $pid, 0;
        $value;
    } @out;
}

subtest 'Parallel polls get the tokens once' => sub {
    my ( $rounds, %count ) = (15);
    foreach ( 1 .. $rounds ) {
        my $id = bcAuthorize( 'online', 'openid' )->{auth_req_id};
        callback( $id, 'approved' );
        my @res = parallel(
            (
                sub {
                    my $res = poll( 'online', $id );
                    return $res->[0] == 200 ? 'tokens' : errorOf($res);
                }
            ) x 6
        );
        $count{ scalar grep { $_ eq 'tokens' } @res }++;
        $count{other}++ if grep { !/^(?:tokens|invalid_grant)$/ } @res;
    }
    is_deeply( \%count, { 1 => $rounds }, 'One winner in every round' )
      or diag explain \%count;
};

subtest 'Parallel callbacks: only one decides, polls do not interfere' => sub {
    my ( $rounds, %count ) = (15);
    foreach ( 1 .. $rounds ) {
        my $id   = bcAuthorize( 'online', 'openid' )->{auth_req_id};
        my $poll = sub { poll( 'online', $id ); 'poll' };
        my @res  = parallel(
            $poll, $poll,
            (
                map {
                    my $status = $_;
                    sub {
                        callback( $id, $status )->[0] == 200 ? $status : 'no';
                    }
                } qw(denied approved denied)
            ),
            $poll
        );
        my @won    = grep { /^(?:denied|approved)$/ } @res;
        my $stored = $ciba->_getCibaSession($id);

        # The request is gone if a poll already used the decision
        $count{ @won == 1 && ( !$stored || $stored->{status} eq $won[0] )
            ? 'ok'
            : join( ',', @won, 'stored', $stored->{status} ) }++;
    }
    is_deeply( \%count, { ok => $rounds }, 'The decision is the one accepted' )
      or diag explain \%count;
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
    my $plugin = $ciba;
    local $plugin->conf->{oidcStorage}        = 't::FakeRedis';
    local $plugin->conf->{oidcStorageOptions} =
      $plugin->conf->{globalStorageOptions};
    ok( $plugin->_claim( 'id', 'grant' ), 'First one' );
    ok( !$plugin->_claim( 'id', 'grant' ), 'Not twice' );
    is_deeply( \@t::FakeRedis::args, [ 'EX', 301, 'NX' ], 'Expires' );
    my ($record) = values %t::FakeRedis::db;
    is( from_json($record)->{_session_kind},
        $plugin->oidc->sessionKind, 'Stored as a session' );
    local $t::FakeRedis::down = 1;
    ok( !$plugin->_claim( 'other', 'grant' ), 'Refused when Redis is down' );
};

clean_sessions();
done_testing();

sub op {
    my $rp = sub {
        my ( $id, %options ) = @_;
        return (
            $id => {
                oidcRPMetaDataOptionsClientID          => $id,
                oidcRPMetaDataOptionsClientSecret      => $id,
                oidcRPMetaDataOptionsIDTokenSignAlg    => 'RS256',
                oidcRPMetaDataOptionsIDTokenExpiration => 3600,
                oidcRPMetaDataOptionsBypassConsent     => 1,
                oidcRPMetaDataOptionsAllowCIBA         => 1,
                oidcRPMetaDataOptionsCIBAMode          => 'poll',
                oidcRPMetaDataOptionsRedirectUris      => 'http://rp.com/',
                map { ( "oidcRPMetaDataOptions$_" => $options{$_} ) }
                  keys %options
            }
        );
    };
    return LLNG::Manager::Test->new( {
            ini => {
                logLevel       => 'error',
                domain         => 'op.com',
                portal         => 'http://auth.op.com/',
                authentication => 'Demo',
                userDB         => 'Same',
                customPlugins  => '::Plugins::OIDCCIBA',
                issuerDBOpenIDConnectActivation => 1,
                oidcRPMetaDataOptions           => {
                    $rp->( 'online',  RefreshToken => 1 ),
                    $rp->( 'offline', AllowOffline => 1 ),
                    $rp->( 'both', RefreshToken => 1, AllowOffline => 1 ),
                    $rp->(
                        'consent',
                        RefreshToken  => 1,
                        AllowOffline  => 1,
                        BypassConsent => 0
                    ),
                },
                oidcServicePrivateKeySig => oidc_key_op_private_sig,
                oidcServicePublicKeySig  => oidc_cert_op_public_sig,
                oidcServiceMetaDataCibaURI              => 'bc-authorize',
                oidcServiceMetaDataCibaCallbackURI      => 'ciba-callback',
                oidcServiceCibaAuthenticationChannelUrl =>
                  'http://ciba-channel/notify',
                oidcServiceCibaCallbackSecret => 'callback_secret',
            }
        }
    );
}
