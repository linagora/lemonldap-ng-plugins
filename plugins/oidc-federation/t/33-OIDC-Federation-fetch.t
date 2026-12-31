use warnings;
use strict;
use Test::More;
use Compress::Zlib;
use Crypt::JWT qw(encode_jwt);
use Crypt::PK::RSA;
use File::Temp qw(tempfile);
use HTTP::Message;
use IO::Socket::INET;
use IO::Uncompress::Gunzip;
use LWP::UserAgent;
use POSIX ();

BEGIN {
    eval { require LWPx::ParanoidAgent };
    plan skip_all => 'LWPx::ParanoidAgent unavailable' if $@;
}

# Only used in the User-Agent
$Lemonldap::NG::Portal::Main::VERSION ||= 'test';

{

    package T::Logger;
    sub new { bless {}, shift }
    for my $level (qw(error warn notice info debug)) {
        no strict 'refs';
        *$level = sub { };
    }

    package T::Federation;
    use Mouse;
    has conf   => ( is => 'rw', default => sub { {} } );
    has logger => ( is => 'rw', default => sub { T::Logger->new } );
    has p      => ( is => 'rw', default => sub { {} } );
    with 'Lemonldap::NG::Portal::Lib::OpenIDFederation';
}

# A real HTTP server, so that LWP and Net::HTTP handle the codings themselves.
# It gives the raw answer stored in %answers and logs each path it is asked.
my %answers;
my ( $hitFh, $hitFile ) = tempfile( UNLINK => 1 );
my ( $server, $port );

sub answer {
    my ( $status, $headers, $body ) = @_;
    return "HTTP/1.1 $status\r\nConnection: close\r\n"
      . join( '', map { "$_\r\n" } @$headers )
      . "\r\n$body";
}

sub sized {
    my ( $body, @headers ) = @_;
    return answer( '200 OK', [ @headers, 'Content-Length: ' . length $body ],
        $body );
}

sub chunked {
    my ( $te, $body, @headers ) = @_;
    return answer(
        '200 OK',
        [ @headers, "Transfer-Encoding: $te" ],
        sprintf( "%x\r\n%s\r\n0\r\n\r\n", length $body, $body )
    );
}

sub zip {
    my ($data) = @_;
    return Compress::Zlib::memGzip($data);
}

sub startServer {
    my $listen = IO::Socket::INET->new(
        LocalAddr => '127.0.0.1',
        Listen    => 5,
        Proto     => 'tcp',
    ) or die "Unable to listen: $!";
    $port   = $listen->sockport;
    $server = fork // die "fork: $!";
    return if $server;

    $SIG{PIPE} = 'IGNORE';
    alarm 120;
    while ( my $client = $listen->accept ) {
        my $path = '';
        while ( my $line = <$client> ) {
            $path = $1 if $line =~ m{^GET (/[^ ?]*)};
            last       if $line =~ /^\r?\n$/;
        }
        syswrite $hitFh, "$path\n";
        print $client $answers{$path} // answer( '404 Not Found', [], '' );
        close $client;
    }
    POSIX::_exit(0);
}

END {
    if ($server) {
        local $?;
        kill 'TERM', $server;
        waitpid $server, 0;
    }
}

sub hits {
    open my $fh, '<', $hitFile or die $!;
    my @l = <$fh>;
    chomp @l;
    return @l;
}

# Nothing may ever be inflated
my $inflated = 0;
{
    no warnings 'redefine';
    my $gunzip  = \&IO::Uncompress::Gunzip::gunzip;
    my $decoded = \&HTTP::Message::decoded_content;
    *IO::Uncompress::Gunzip::gunzip = sub { $inflated++; $gunzip->(@_) };
    *HTTP::Message::decoded_content = sub { $inflated++; $decoded->(@_) };
}

# The refused bodies all hold this statement once decoded
my $jwt = 'aaa.bbb.ccc';
my $big = $jwt . "\n" x 600_000;
my @ct  = ('Content-Type: application/entity-statement+jwt');
%answers = (
    '/ok'         => sized( $jwt, @ct ),
    '/okchunked'  => chunked( 'chunked', $jwt, @ct ),
    '/identity'   => sized( $jwt, @ct, 'Content-Encoding: identity' ),
    '/gzip'       => sized( zip($jwt), @ct, 'Content-Encoding: gzip' ),
    '/gzipgzip'   =>
      sized( zip( zip($jwt) ), @ct, 'Content-Encoding: gzip, gzip' ),
    '/mislabeled' => sized( $jwt, @ct, 'Content-Encoding: gzip' ),
    '/tegzip'     => chunked( 'gzip, chunked', zip($jwt), @ct ),
    '/big'        => sized( $big, @ct ),
    '/bigchunked' => chunked( 'chunked', $big, @ct ),
    '/error'      => answer( '500 Oops', \@ct, $jwt ),
);
startServer();

foreach my $private ( 0, 1 ) {
    my $fed =
      T::Federation->new(
        conf => { oidcFederationAllowPrivateHosts => $private } );
    my $class =
      $private
      ? 'LWP::UserAgent'
      : 'Lemonldap::NG::Portal::Lib::OpenIDFederation::Agent';
    subtest $class => sub {
        is( ref $fed->ua, $class, 'expected agent' );
        $fed->ua->whitelisted_hosts('127.0.0.1') unless $private;
        $fed->ua->add_handler(
            request_prepare => sub {
                is( $_[0]->header('Accept-Encoding'),
                    'identity', 'no compression asked' );
                return;
            }
        );

        foreach my $case (qw(ok okchunked identity)) {
            is( $fed->_fetchJwt("http://127.0.0.1:$port/$case"),
                $jwt, "$case is accepted" );
        }
        foreach my $case (qw(gzip gzipgzip mislabeled tegzip big bigchunked error)) {
            $inflated = 0;
            my $before = hits();
            is( scalar $fed->_fetchJwt("http://127.0.0.1:$port/$case"),
                undef, "$case is refused" );
            is( hits() - $before, 1, 'the server was asked' );
            is( $inflated,        0, 'nothing was inflated' );
        }
    };
}

subtest 'compressed statements are refused before any decoding' => sub {
    my $pk = Crypt::PK::RSA->new;
    $pk->generate_key(256);
    my $jwk = $pk->export_key_jwk( 'public', 1 );
    $jwk->{kid} = 'k';
    my %args = (
        payload => {
            iss  => 'https://a.example',
            sub  => 'https://a.example',
            exp  => time + 600,
            jwks => { keys => [$jwk] },
        },
        alg => 'RS256',
        key => $pk,
    );
    my %typ  = ( kid => 'k', typ => 'entity-statement+jwt' );
    my $fed  = T::Federation->new;
    my $good = encode_jwt( %args, extra_headers => {%typ} );
    my $zip  = encode_jwt( %args, extra_headers => {%typ}, zip => 'deflate' );

    # The other serialization that Crypt::JWT accepts
    my $json = encode_jwt(
        %args,
        extra_headers => {%typ},
        zip           => 'deflate',
        serialization => 'flattened'
    );

    my $calls = 0;
    no warnings 'redefine';
    my $orig = \&Crypt::JWT::_payload_unzip;
    local *Crypt::JWT::_payload_unzip = sub { $calls++; $orig->(@_) };

    # Check the fixtures
    foreach ( $zip, $json ) {
        is( Crypt::JWT::decode_jwt( token => $_, key => $pk )->{iss},
            'https://a.example', 'Crypt::JWT accepts the statement' );
    }
    is( $calls, 2, 'and inflates it' );

    $calls = 0;
    foreach my $jwks ( undef, [$jwk] ) {
        my $how = $jwks ? 'given keys' : 'embedded keys';
        is( ( $fed->_decodeEntityStatement( $good, $jwks ) || {} )->{iss},
            'https://a.example', "$how: normal statement" );
        is( $fed->_decodeEntityStatement( $zip, $jwks ),
            undef, "$how: compressed statement" );
        is( $fed->_decodeEntityStatement( $json, $jwks ),
            undef, "$how: compressed statement, JSON serialization" );
    }
    is( $calls, 0, 'nothing was inflated' );
};

done_testing();
