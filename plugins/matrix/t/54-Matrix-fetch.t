use warnings;
use strict;
use Test::More;
use JSON;
use Compress::Zlib;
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

{

    package T::Logger;
    our @lines;
    sub new { bless {}, shift }
    for my $level (qw(error warn notice info debug)) {
        no strict 'refs';
        *$level = sub { push @lines, $_[1] };
    }

    package T::Matrix;
    use Mouse;
    has conf       => ( is => 'ro', default => sub { {} } );
    has logger     => ( is => 'ro', default => sub { T::Logger->new } );
    has userLogger => ( is => 'ro', default => sub { T::Logger->new } );
    with 'Lemonldap::NG::Common::Matrix';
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

my $sub     = '{"sub":"@alice:m.org"}';
my $wk      = '{"m.server":"delegated.org:1234"}';
my $padding = ' ' x 100_000;
my @json    = ('Content-Type: application/json');

# The refused bodies are all valid once decoded, or if the label is ignored
foreach ( [ sub => $sub ], [ wk => $wk ] ) {
    my ( $name, $body ) = @$_;
    my %cases = (
        ok         => sized( $body, @json ),
        okchunked  => chunked( 'chunked', $body, @json ),
        identity   => sized( $body, @json, 'Content-Encoding: identity' ),
        gzip       => sized( zip($body), @json, 'Content-Encoding: gzip' ),
        gzipgzip   =>
          sized( zip( zip($body) ), @json, 'Content-Encoding: gzip, gzip' ),
        mislabeled => sized( $body, @json, 'Content-Encoding: gzip' ),
        tegzip     => chunked( 'gzip, chunked', zip($body), @json ),
        big        => sized( $body . $padding, @json ),
        bigchunked => chunked( 'chunked', $body . $padding, @json ),
    );
    my $path = $name eq 'wk'
      ? '/.well-known/matrix/server'
      : '/_matrix/federation/v1/openid/userinfo';
    $answers{"/$name/$_$path"} = $cases{$_} foreach keys %cases;
}
my $info = '/_matrix/federation/v1/openid/userinfo';
$answers{"/log/array$info"}  = sized( "[\r\n\"forged\"," . '1,' x 500 . '1]' );
$answers{"/log/nojson$info"} = sized( "\r\nforged \e[31m" . 'A' x 1000 );
$answers{"/log/badsub$info"} =
  sized( JSON::to_json( { sub => "\@a:b\r\nforged" . 'A' x 1000 } ) );
$answers{'/log/badname/.well-known/matrix/server'} =
  sized( JSON::to_json( { 'm.server' => "b_d\r\nforged" . 'A' x 1000 } ) );
startServer();

# The agents to check: the default one of the library, the paranoid one of the
# plugin and its clone for the internal hosts of a RP
my %agents = ( default => sub { T::Matrix->new->ua } );
SKIP: {
    skip 'Portal libraries unavailable', 1
      unless eval {
        require Lemonldap::NG::Portal::Main;
        require Lemonldap::NG::Portal::Plugins::MatrixTokenExchange;
      };
    my $new = sub {
        my $plugin =
          bless { conf => {}, logger => T::Logger->new },
          'T::MatrixTokenExchange';
        return $plugin;
    };
    @T::MatrixTokenExchange::ISA =
      ('Lemonldap::NG::Portal::Plugins::MatrixTokenExchange');
    no warnings 'once';
    *T::MatrixTokenExchange::conf                = sub { $_[0]->{conf} };
    *T::MatrixTokenExchange::logger              = sub { $_[0]->{logger} };
    *T::MatrixTokenExchange::_internalHostsCache = sub { $_[0]->{cache} ||= {} };
    $agents{paranoid} = sub {
        my $ua = $new->()->_paranoidUa('');
        $ua->whitelisted_hosts('127.0.0.1');
        return $ua;
    };
    $agents{clone} = sub { $new->()->_paranoidUa('127.0.0.1') };
    isa_ok( $agents{$_}->(), 'LWPx::ParanoidAgent', $_ )
      foreach qw(paranoid clone);
}
cmp_ok( scalar( keys %agents ), '==', 3, 'the three agents are checked' );

my $m = T::Matrix->new;

# No SRV record: the .well-known fallback is then visible
my @fallback;
{
    no warnings 'redefine';
    *T::Matrix::_dnsResolve =
      sub { push @fallback, $_[1]; return "https://srv.$_[1]:8448/" };
}

foreach my $name ( sort keys %agents ) {
    subtest "$name agent" => sub {
        my $ua = $agents{$name}->();
        is( $ua->max_size, 65536, 'size limit' );
        $ua->add_handler(
            request_prepare => sub {
                my ($req) = @_;
                is( $req->header('Accept-Encoding'),
                    'identity', 'no compression asked' );

                # serverResolve only knows https on port 443
                my $case = $req->uri->host;
                if ( $case =~ s/\.wk\.org$// ) {
                    $req->uri( "http://127.0.0.1:$port/"
                          . ( $case =~ /^log-(.*)/ ? "log/$1" : "wk/$case" )
                          . $req->uri->path );
                }
                return;
            }
        );

        foreach my $case (qw(ok okchunked identity)) {
            is( scalar $m->validateMatrixToken(
                    "http://127.0.0.1:$port/sub/$case", 'secret', $ua ),
                '@alice:m.org', "userinfo $case is accepted" );
            is( scalar $m->serverResolve( "$case.wk.org", $ua ),
                'https://delegated.org:1234/', ".well-known $case is used" );
        }

        foreach my $case (qw(gzip gzipgzip mislabeled tegzip big bigchunked)) {
            @T::Logger::lines = ();
            $inflated = 0;
            my $before = hits();
            is( scalar $m->validateMatrixToken(
                    "http://127.0.0.1:$port/sub/$case", 'secret', $ua ),
                undef, "userinfo $case is refused" );
            @fallback = ();
            is( scalar $m->serverResolve( "$case.wk.org", $ua ),
                "https://srv.$case.wk.org:8448/",
                ".well-known $case counts as missing" );
            is_deeply( \@fallback, ["$case.wk.org"], 'SRV lookup done' );
            is( hits() - $before, 2, 'the server was asked' );
            is( $inflated,        0, 'nothing was inflated' );
            ok( !( grep { /secret/ } @T::Logger::lines ),
                'the token is not logged' );
        }

        foreach my $case (qw(array nojson badsub)) {
            @T::Logger::lines = ();
            is( scalar $m->validateMatrixToken(
                    "http://127.0.0.1:$port/log/$case", 'secret', $ua ),
                undef, "$case is refused" );
            checkLog($case);
        }
        @T::Logger::lines = ();
        is( scalar $m->serverResolve( 'log-badname.wk.org', $ua ),
            undef, 'bad delegated name is refused' );
        checkLog('badname');
    };
}

sub checkLog {
    my ($case) = @_;
    ok( ( grep { /forged/ } @T::Logger::lines ), "$case: excerpt logged" )
      or explain \@T::Logger::lines;
    ok( !( grep { /[^\x20-\x7E]/ } @T::Logger::lines ),
        "$case: no control character" );
    ok( !( grep { length > 300 } @T::Logger::lines ), "$case: short" );
}

done_testing();
