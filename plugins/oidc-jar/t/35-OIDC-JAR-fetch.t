use warnings;
use strict;
use Test::More;
use IO::String;
use Net::DNS;
use Compress::Zlib;
use File::Temp qw(tempfile);
use HTTP::Message;
use IO::Socket::INET;
use IO::Uncompress::Gunzip;
use LWP::UserAgent;
use POSIX ();

BEGIN {
    require 't/test-lib.pm';
    require 't/oidc-lib.pm';
    eval { require LWPx::ParanoidAgent };
    plan skip_all => 'LWPx::ParanoidAgent unavailable' if $@;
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

# Count the connections that the agents try to open. Never leave this host.
my @connections;
{
    require LWP::Protocol::http;
    require LWPx::Protocol::http_paranoid;
    no warnings 'redefine';
    foreach my $class (qw(LWP::Protocol::http LWPx::Protocol::http_paranoid)) {
        no strict 'refs';
        my $orig = \&{"${class}::_new_socket"};
        *{"${class}::_new_socket"} = sub {
            my ( $self, $host, @args ) = @_;

            # The paranoid agent resolves the name here, before connecting
            my @addrs =
                $self->{ua}->can('_resolve')
              ? $self->{ua}->_resolve( $host, $args[2], $args[1] )
              : ($host);
            die "$host has no address\n" unless @addrs;
            push @connections, $host;
            die "$host is not this host\n"
              if grep { $_ ne '127.0.0.1' } @addrs;
            return $orig->( $self, $host, @args );
        };
    }
}

# Fake DNS for the paranoid agent
{

    package MockResolver;
    our @ISA = ('Net::DNS::Resolver');
    our %dns = (
        'internal.example' => '127.0.0.1',
        'cluster.example'  => '100.64.1.1',
    );
    sub new    { bless {}, shift }
    sub bgsend { $_[0]->{q} = $_[1]; 'MOCK' }

    sub bgread {
        my $name   = $_[0]->{q};
        my $packet = Net::DNS::Packet->new($name);
        $packet->push( answer => Net::DNS::RR->new("$name 60 A $dns{$name}") )
          if $dns{$name};
        return $packet;
    }
}

# Let the tests adapt the agent of the plugin
my ( @whitelist, $lastUa );
{
    require Lemonldap::NG::Portal::Plugins::OIDCJar;
    no warnings 'redefine';
    my $orig = \&Lemonldap::NG::Portal::Plugins::OIDCJar::_requestUriAgent;
    *Lemonldap::NG::Portal::Plugins::OIDCJar::_requestUriAgent = sub {
        $lastUa = $orig->(@_);
        if ( $lastUa->isa('LWPx::ParanoidAgent') ) {
            $lastUa->resolver( MockResolver->new );
            $lastUa->whitelisted_hosts(@whitelist);
        }
        return $lastUa;
    };
}

my $op = op();
my $jwt =
  $op->p->loadedModules->{'Lemonldap::NG::Portal::Issuer::OpenIDConnect'}
  ->createJWT( {
        client_id     => 'rpid',
        response_type => 'code',
        scope         => 'openid',
        redirect_uri  => 'http://redirect.uri/',
    },
    'HS256', 'rp'
  );

# The refused bodies all hold this request object once decoded
my $big = $jwt . "\n" x 100_000;
my @ct  = ('Content-Type: application/jwt');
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
    '/badtype'    => sized( $jwt, 'Content-Type: text/plain' ),
    '/error'      => answer( '500 Oops',  \@ct, $jwt ),
    '/redirect'   => answer( '302 Found', [ @ct, 'Location: /ok' ], $jwt ),
);
startServer();

testDownload( $op, 'Lemonldap::NG::Portal::Plugins::OIDCJar::Agent' );

subtest 'private addresses are not contacted by default' => sub {
    @whitelist = ();
    my $id = login( $op, 'french' );
    foreach my $base (
        "http://127.0.0.1:$port",      "http://localhost:$port",
        "http://2130706433:$port",     "http://[::1]:$port",
        "http://internal.example:$port", 'http://cluster.example',
        'http://169.254.169.254',      'https://169.254.169.254',
        'http://100.64.0.1',           'http://10.0.0.1',
      )
    {
        @connections = ();
        my $before = hits();
        foreach my $session ( $id, undef ) {
            my $res = request( $op, "$base/ok", $session );
            unlike( getHeader( $res, 'Location' ) // '',
                qr/[?&]code=/, "$base: no code" );
            expectRedirection( $res,
                qr,http://redirect.uri/.*error=invalid_request_uri, )
              if $session;
        }
        is_deeply( \@connections, [], "$base: no connection" );
        is( hits() - $before, 0, "$base: no request received" );
    }
};

# Portals of a same process share their configuration: do this one last
$op = op(1);
testDownload( $op, 'LWP::UserAgent' );

subtest 'oidcJarAllowPrivateHosts allows them' => sub {
    my $id  = login( $op, 'french' );
    my $res = request( $op, "http://127.0.0.1:$port/ok", $id );
    expectRedirection( $res, qr,http://redirect.uri/.*code=, );
};

clean_sessions();
done_testing();

sub testDownload {
    my ( $op, $class ) = @_;
    my $jar = $op->p->loadedModules->{'Lemonldap::NG::Portal::Plugins::OIDCJar'};
    subtest "download with $class" => sub {
        @whitelist = ('127.0.0.1');
        foreach my $case (qw(ok okchunked identity)) {
            is( $jar->_fetchRequestUri("http://127.0.0.1:$port/$case"),
                $jwt, "$case is accepted" );
        }
        is( ref $lastUa,       $class, 'expected agent' );
        is( $lastUa->timeout,  7,      'timeout' );
        is( $lastUa->max_size, 65536,  'size limit' );
        is( $lastUa->ssl_opts('SSL_ca_file'),
            '/my/ca.pem', 'lwpSslOpts is used' );
        is_deeply(
            $jar->conf->{lwpSslOpts},
            { SSL_ca_file => '/my/ca.pem' },
            'the configuration is left untouched'
        );

        foreach my $case (
            qw(gzip gzipgzip mislabeled tegzip big bigchunked badtype error redirect))
        {
            $inflated = 0;
            my $before = hits();
            is( $jar->_fetchRequestUri("http://127.0.0.1:$port/$case"),
                undef, "$case is refused" );
            is( hits() - $before, 1, 'the server was asked once' );
            is( $inflated,        0, 'nothing was inflated' );
        }

        foreach my $uri (
            "file://$hitFile", "ftp://127.0.0.1:$port/ok",
            'data:application/jwt,a.b.c', '/ok'
          )
        {
            @connections = ();
            is( $jar->_fetchRequestUri($uri), undef, "$uri is refused" );
            is_deeply( \@connections, [], 'no connection' );
        }
    };
}

sub request {
    my ( $op, $uri, $id ) = @_;
    return $op->_get(
        '/oauth2/authorize',
        query => buildForm( {
                response_type => 'code',
                client_id     => 'rpid',
                scope         => 'openid',
                state         => 'xxyy',
                redirect_uri  => 'http://redirect.uri/',
                request_uri   => $uri,
            }
        ),
        accept => 'text/html',
        ( $id ? ( cookie => "lemonldap=$id" ) : () ),
    );
}

sub op {
    my ($private) = @_;
    return LLNG::Manager::Test->new( {
            ini => {
                logLevel                        => 'error',
                domain                          => 'idp.com',
                portal                          => 'http://auth.op.com/',
                authentication                  => 'Demo',
                userDB                          => 'Same',
                issuerDBOpenIDConnectActivation => 1,
                customPlugins                   => '::Plugins::OIDCJar',
                lwpSslOpts => { SSL_ca_file => '/my/ca.pem' },
                oidcJarRequestUriTimeout => 7,
                ( $private ? ( oidcJarAllowPrivateHosts => 1 ) : () ),
                oidcServiceAllowAuthorizationCodeFlow => 1,
                oidcRPMetaDataExportedVars => { rp => { name => 'cn' } },
                oidcRPMetaDataOptions      => {
                    rp => {
                        oidcRPMetaDataOptionsDisplayName    => 'RP',
                        oidcRPMetaDataOptionsClientID       => 'rpid',
                        oidcRPMetaDataOptionsClientSecret   => 'rpid',
                        oidcRPMetaDataOptionsIDTokenSignAlg => 'RS256',
                        oidcRPMetaDataOptionsBypassConsent  => 1,
                        oidcRPMetaDataOptionsRequestUris    => '*',
                        oidcRPMetaDataOptionsRedirectUris   =>
                          'http://redirect.uri/',
                    },
                },
                oidcServicePrivateKeySig => oidc_key_op_private_sig,
                oidcServicePublicKeySig  => oidc_cert_op_public_sig,
            },
        }
    );
}
