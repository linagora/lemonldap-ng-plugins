use warnings;
use Test::More;
use strict;
use IO::String;
use MIME::Base64 qw(encode_base64);
use JSON;
use POSIX       ();
use Time::HiRes qw(time sleep);
use Crypt::JWT  qw(encode_jwt);

BEGIN {
    require 't/test-lib.pm';
    require 't/oidc-lib.pm';
}

# A pushed request, or a request object with a jti, gives one answer only

my %request = (
    response_type => 'code',
    client_id     => 'rp',
    scope         => 'openid',
    state         => 'x',
    redirect_uri  => 'http://rp.com/',
);
my $n     = 0;
my $op    = op('::Plugins::OIDCPushedAuthRequest, ::Plugins::OIDCJar');
my $id    = login( $op, 'french' );
my %cases = (
    signed => sub {
        my %params = ( %request, @_ );
        return ( %params, request => object(@_) );
    },
    pushed => sub {
        my %params = ( %request, @_ );
        return (
            client_id   => $params{client_id},
            request_uri => pushed( $op, \%params )
        );
    },
);

foreach my $case ( sort keys %cases ) {
    subtest "$case: simultaneous requests" => sub {
        my ( $none, $many ) = ( 0, 0 );
        foreach ( 1 .. 25 ) {
            my %params = $cases{$case}->();
            my $start  = time + 0.05;
            my @children;
            foreach ( 1 .. 3 ) {
                my $pid = open( my $fh, '-|' ) // die "fork: $!";
                unless ($pid) {
                    sleep( $start - time ) if $start > time;
                    my $res = authorize( $op, $id, {%params} );
                    print(
                        ( getRedirection($res) // '' ) =~ /[?&]code=/
                        ? "code\n"
                        : "refused\n"
                    );
                    close STDOUT;
                    POSIX::_exit(0);
                }
                push @children, $fh;
            }
            my $codes = 0;
            foreach my $fh (@children) {
                $codes += grep { /^code/ } <$fh>;
                close $fh;
            }
            $none++ if $codes == 0;
            $many++ if $codes > 1;
        }
        is( $many, 0, 'never more than one code' );
        is( $none, 0, 'always one' );
    };

    subtest "$case: refused consent" => sub {
        my %params = $cases{$case}->( client_id => 'consent' );
        my $res    = authorize( $op, $id, {%params} );
        my ( $host, $uri, $form ) = expectForm( $res, undef, undef, 'confirm' );
        $form =~ s/confirm=/confirm=-/;
        $res = $op->_post(
            '/oauth2/authorize',
            IO::String->new($form),
            accept => 'text/html',
            cookie => "lemonldap=$id",
            length => length($form),
        );
        expectRedirection( $res, qr#error=consent_required# );

        $res = authorize( $op, $id, {%params} );
        unlike( $res->[2]->[0] // '', qr/name="confirm"/,  'not asked again' );
        unlike( getRedirection($res) // '', qr/[?&]code=/, 'no code' );
    };
}

subtest 'log level of the ignored parameters' => sub {
    my %expected = ( nonce => 'notice', display => 'info' );
    foreach my $param ( sort keys %expected ) {
        my %seen;
        {
            no warnings qw(redefine once);

            package Lemonldap::NG::Common::Logger::Std;
            local *notice = sub { $seen{notice} .= $_[1]; 1 };
            local *info   = sub { $seen{info}   .= $_[1]; 1 };
            main::authorize( $op, $id, { $cases{signed}->(), $param => 'x' } );
        }
        like( $seen{ $expected{$param} } // '',
            qr/JAR: ignored parameters.*: \Q$param\E/, $param );
    }
};

clean_sessions();
done_testing();

sub object {
    return encode_jwt(
        payload => JSON::to_json( { %request, @_, jti => 'jti-' . $n++ } ),
        alg     => 'HS256',
        key     => 'secret',
    );
}

sub pushed {
    my ( $op, $params ) = @_;
    my $form = buildForm($params);
    my $res  = $op->_post(
        '/oauth2/par',
        IO::String->new($form),
        accept => 'application/json',
        length => length($form),
        custom => {
            HTTP_AUTHORIZATION => 'Basic '
              . encode_base64( "$params->{client_id}:secret", '' ),
        },
    );
    is( $res->[0], 201, 'pushed' );
    return from_json( $res->[2]->[0] )->{request_uri};
}

sub op {
    my ($plugins) = @_;
    return LLNG::Manager::Test->new(
        {
            ini => {
                logLevel                              => 'error',
                domain                                => 'op.com',
                portal                                => 'http://auth.op.com/',
                authentication                        => 'Demo',
                userDB                                => 'Same',
                issuerDBOpenIDConnectActivation       => 1,
                customPlugins                         => $plugins,
                oidcServiceAllowAuthorizationCodeFlow => 1,
                oidcServiceMetaDataPushedAuthURI      => 'par',
                oidcServicePushedAuthExpiration       => 60,
                oidcRPMetaDataOptions                 => {
                    map {
                        (
                            $_ => {
                                oidcRPMetaDataOptionsClientID       => $_,
                                oidcRPMetaDataOptionsClientSecret   => 'secret',
                                oidcRPMetaDataOptionsIDTokenSignAlg => 'RS256',
                                oidcRPMetaDataOptionsRedirectUris   =>
                                  'http://rp.com/',
                                oidcRPMetaDataOptionsPAR           => 'allowed',
                                oidcRPMetaDataOptionsBypassConsent => $_ eq
                                  'rp',
                            }
                        )
                    } qw(rp consent)
                },
                oidcServicePrivateKeySig => oidc_key_op_private_sig,
                oidcServicePublicKeySig  => oidc_cert_op_public_sig,
            },
        }
    );
}
