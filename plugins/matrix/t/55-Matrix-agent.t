use warnings;
use strict;
use Test::More;
use File::Temp qw(tempdir tempfile);
use Hash::MultiValue;
use IO::Select;
use IO::Socket::IP;
use Net::DNS;
use POSIX ();
use Socket qw(AI_NUMERICHOST EAI_NONAME);

BEGIN {
    eval {
        require LWPx::ParanoidAgent;
        require IO::Socket::SSL;
        require IO::Socket::SSL::Utils;
    };
    plan skip_all => 'LWPx::ParanoidAgent or IO::Socket::SSL unavailable'
      if $@;
    delete @ENV{ grep { /^(?:HTTPS_|PERL_LWP_|SSL_CERT_)|_proxy$/i } keys %ENV };
}

# Where do the agents really connect? The resolver of LWPx::ParanoidAgent and
# the one of the system are replaced by two tables that disagree.
my %checked = (
    'good.example'    => '127.0.0.1',       # allowed by the tests
    'wrong.example'   => '127.0.0.1',
    'rebind4.example' => '198.51.100.7',    # TEST-NET-2, never contacted
    'rebind6.example' => '198.51.100.7',
    'mapped.example'  => '198.51.100.7',
    'srv.example'     => '127.0.0.1',
    'private.example' => '10.0.0.5',

    # An answer for an IPv6 literal must not make it acceptable
    map { $_ => '127.0.0.1' }
      qw(::1 0:0:0:0:0:0:0:1 ::ffff:127.0.0.1 ::ffff:7f00:1),
);
my %system = (
    'good.example'    => '127.0.0.1',
    'wrong.example'   => '127.0.0.1',
    'rebind4.example' => '127.0.0.1',
    'rebind6.example' => '::1',
    'mapped.example'  => '::ffff:127.0.0.1',
    'srv.example'     => '127.0.0.1',
);

{

    package T::Resolver;
    our @ISA = ('Net::DNS::Resolver');
    sub new    { bless {}, shift }
    sub bgsend { $_[0]->{q} = $_[1]; 'MOCK' }

    sub bgread {
        my $name   = $_[0]->{q};
        my $packet = Net::DNS::Packet->new($name);
        $packet->push(
            answer => Net::DNS::RR->new("$name 60 A $checked{$name}") )
          if $checked{$name};
        return $packet;
    }

    package T::Logger;
    our @lines;
    sub new { bless {}, shift }
    for my $level (qw(error warn notice info debug)) {
        no strict 'refs';
        *$level = sub { push @lines, $_[1] };
    }
}

my @asked;
{
    no warnings 'redefine';
    my $real = \&Socket::getaddrinfo;
    *IO::Socket::IP::getaddrinfo = sub {
        my ( $host, $service, $hints ) = @_;
        $host //= '';
        push @asked, $host;
        my $ip = $system{$host} // $host;
        return EAI_NONAME
          unless $ip =~ /^127\.|:/;    # nothing leaves this host
        return $real->(
            $ip, $service, { %{ $hints || {} }, flags => AI_NUMERICHOST }
        );
    };
}

# Throwaway certificate, only valid for good.example, and another one
my $dir = tempdir( CLEANUP => 1 );

sub makeCert {
    my ($name) = @_;
    my ( $cert, $key ) = IO::Socket::SSL::Utils::CERT_create(
        subject         => { commonName => $name },
        subjectAltNames => [ [ DNS => $name ] ],
    );
    IO::Socket::SSL::Utils::PEM_cert2file( $cert, "$dir/$name.crt" );
    IO::Socket::SSL::Utils::PEM_key2file( $key, "$dir/$name.key" );
    return ( "$dir/$name.crt", "$dir/$name.key" );
}
my ( $crt, $key ) = makeCert('good.example');
my ($otherCrt)    = makeCert('other.example');

# One server for: http on IPv4, http on IPv6, https on IPv4
my ( $hitFh, $hitFile ) = tempfile( UNLINK => 1 );
my ( $nameFh, $nameFile ) = tempfile( UNLINK => 1 );    # Host header and SNI
my %listen = (
    http  => [ '127.0.0.1', 0 ],
    http6 => [ '::1',       0 ],
    https => [ '127.0.0.1', 1 ],
);
my ( %sock, %port );
foreach ( keys %listen ) {
    $sock{$_} = IO::Socket::IP->new(
        LocalHost => $listen{$_}->[0],
        LocalPort => 0,
        Listen    => 5,
        Proto     => 'tcp',
    ) or next;    # no IPv6 here?
    $port{$_} = $sock{$_}->sockport;
}
ok( $port{http} && $port{https}, 'servers are listening' );

my $server = fork // die "fork: $!";
unless ($server) {
    $SIG{PIPE} = 'IGNORE';
    alarm 120;
    my $select = IO::Select->new( values %sock );
    while ( my @ready = $select->can_read ) {
        serve($_) foreach @ready;
    }
    POSIX::_exit(0);
}
close $_ foreach values %sock;

END {
    if ($server) {
        local $?;
        kill 'TERM', $server;
        waitpid $server, 0;
    }
}

sub serve {
    my ($listen) = @_;
    my ($name)   = grep { $sock{$_} == $listen } keys %sock;
    my $client   = $listen->accept or return;
    syswrite $hitFh, "$name\n";
    my $peer = '';
    if ( $listen{$name}->[1] ) {
        IO::Socket::SSL->start_SSL(
            $client,
            SSL_server          => 1,
            SSL_cert_file       => $crt,
            SSL_key_file        => $key,
            SSL_verify_mode     => 1,
            SSL_verify_callback => sub { 1 },
            Timeout             => 5,
        ) or return;
        $peer = $client->peer_certificate('commonName') // '';
    }
    my ( $path, $token, $host ) = ( '', '', '' );
    while ( my $line = <$client> ) {
        ( $path, $token ) = ( $1, $2 // '' )
          if $line =~ m{^GET ([^ ?]*)(?:\?access_token=(\S*))?};
        $host = $1 if $line =~ /^Host: *(.*?)\r?\n$/i;
        last       if $line =~ /^\r?\n$/;
    }
    syswrite $nameFh, "$host "
      . ( $listen{$name}->[1] ? $client->get_servername // '' : '' ) . "\n";
    if ( $path eq '/drip' ) {
        syswrite( $client, "HTTP/1.1 200 OK\r\nX-Drip: " );
        while ( syswrite( $client, 'x' ) ) {
            select undef, undef, undef, 0.2;
        }
        return;
    }
    my ( $status, $header, $body ) = ( '200 OK', '', "a.b.c$peer" );
    my $evil = "x\e[31m\x80" . 'A' x 1000;
    $status = "500 $evil"                                 if $path eq '/status';
    $header = "Content-Encoding: $evil\r\n"               if $path eq '/ce';
    $header = "Transfer-Encoding: $evil\r\n"              if $path eq '/te';
    ( $status, $header ) = ( '302 Found', "Location: $1\r\n" )
      if $path =~ m{^/to/(.*)};
    if ( $path =~ m{/openid/userinfo$} ) {
        $body = '{"sub":"@alice:good.example"}';
        ( $status, $header ) = ( '302 Found', "Location: https://$1/\r\n" )
          if $token =~ /^to-(.*)/;
    }
    print $client "HTTP/1.1 $status\r\nConnection: close\r\n"
      . ( $path eq '/type' ? "Content-Type: $evil" : 'Content-Type: application/jwt' )
      . "\r\n$header"
      . 'Content-Length: '
      . length($body)
      . "\r\n\r\n$body";
    close $client;
}

sub hits {
    open my $fh, '<', $hitFile or die $!;
    my @l = <$fh>;
    return scalar @l;
}

sub refused {
    my ( $ua, $url, $name, $hits ) = @_;
    my $before = hits();
    my $res    = $ua->get($url);
    ok( !$res->is_success, "$name is refused" )
      or diag $res->status_line;
    is( hits() - $before, $hits, "$name: $hits connection(s)" )
      if defined $hits;
    return $res;
}

sub accepted {
    my ( $ua, $url, $name ) = @_;
    my $res = $ua->get($url);
    ok( $res->is_success, "$name is accepted" ) or diag $res->status_line;
    return $res;
}

sub testAddresses {
    my ( $new, $redirects ) = @_;
    my $ua = $new->( {} );
    isa_ok( $ua, 'LWPx::ParanoidAgent' );

    @asked = ();
    foreach my $server ( sort keys %port ) {
        ( my $scheme = $server ) =~ s/6//;
        foreach my $host (qw(rebind4 rebind6 mapped)) {
            my $url = "$scheme://$host.example:$port{$server}/";
            refused( $ua, $url, "$host on $server", 0 );

            # Same after a redirect from an allowed host
            refused( $ua, "http://good.example:$port{http}/to/$url",
                "redirect to $host on $server", 1 )
              if $redirects;
        }
        refused( $ua, "$scheme://$_:$port{$server}/", "$_ on $server", 0 )
          foreach
          qw([::1] [0:0:0:0:0:0:0:1] [::ffff:127.0.0.1] [::ffff:7f00:1]);
    }
    is_deeply( [ grep { !/^(?:127\.0\.0\.1|198\.51\.100\.7)$/ } @asked ],
        [], 'the system resolver only got checked addresses' );
    ok( ( grep { $_ eq '198.51.100.7' } @asked ),
        'the checked address was used' );

    # The Host header and the certificate are still those of the name
    accepted( $ua, "http://good.example:$port{http}/", 'an allowed host' );

    # If the library stopped giving a checked address, there would be no
    # connection
    foreach my $case (
        [ 'no address', PeerHost => 'good.example' ],
        [ 'a name instead of an address', PeerAddr => 'good.example' ]
      )
    {
        my ( $name, @peer ) = @$case;
        no warnings 'redefine';
        my $orig = \&IO::Socket::new;
        local *IO::Socket::new = sub {
            my ( $class, %args ) = @_;
            delete @args{qw(PeerAddr PeerHost)};
            return $orig->( $class, %args, @peer );
        };
        refused( $ua, "http://good.example:$port{http}/", $name, 0 );
    }
    foreach my $left (qw(1 2)) {
        my $ua = $new->( {} );
        $ua->timeout($left);
        accepted( $ua, "http://good.example:$port{http}/",
            "with a timeout of $left, a quick answer" );
    }
    foreach my $scheme (qw(http https)) {
        my $ua = $new->( { SSL_ca_file => $crt } );
        $ua->timeout(1);
        my $start = time;
        refused( $ua, "$scheme://good.example:$port{$scheme}/drip",
            "endless header over $scheme" );
        cmp_ok( time - $start, '<', 6, 'the timeout is a total one' );
    }
}

sub testTls {
    my ($new) = @_;
    my $good  = "https://good.example:$port{https}/";
    my $wrong = "https://wrong.example:$port{https}/";
    my @ca    = ( SSL_ca_file => $crt );

    accepted( $new->( {@ca} ), $good, 'the right name' );
    refused( $new->( {@ca} ), $wrong, 'a wrong name' );
    refused( $new->( {} ), $good, 'an untrusted certificate' );
    refused( $new->( { SSL_verify_mode => 0 } ),
        $good, 'an untrusted certificate with only SSL_verify_mode = 0' );
    is(
        accepted(
            $new->( { @ca, SSL_cert_file => $crt, SSL_key_file => $key } ),
            $good, 'a client certificate'
        )->content,
        'a.b.cgood.example',
        'it was sent'
    );

    # Environment
    foreach my $env (
        [ PERL_LWP_SSL_VERIFY_HOSTNAME => 0 ],
        [ HTTPS_CA_FILE                => $otherCrt ],
        [ HTTPS_CA_DIR                 => $dir ],
      )
    {
        local $ENV{ $env->[0] } = $env->[1];
        refused( $new->( {} ),    $good,  "$env->[0]: untrusted certificate" );
        refused( $new->( {@ca} ), $wrong, "$env->[0]: wrong name" );

        # LWP stores the choice of the environment in the hash it is given
        my $conf = {@ca};
        LWP::UserAgent->new( ssl_opts => $conf );
        is( $conf->{verify_hostname}, 0, 'configuration modified by LWP' );
        refused( $new->($conf), $wrong,
            "$env->[0]: wrong name, modified configuration" );
    }

    # Choices of the administrator
    my @noname = ( verify_hostname => 0 );
    accepted( $new->( { @ca, @noname } ), $wrong, 'verify_hostname = 0: name' );
    refused( $new->( {@noname} ),
        $good, 'verify_hostname = 0: untrusted certificate' );
    refused( $new->( { @noname, SSL_verify_mode => 1 } ),
        $good, 'verify_hostname = 0, SSL_verify_mode = 1: untrusted' );
    accepted( $new->( { @noname, SSL_verify_mode => 0 } ),
        $good, 'both set to 0: untrusted' );

    # Last, because it cannot be undone: CA known by IO::Socket::SSL
    my %saved = IO::Socket::SSL::default_ca();
    IO::Socket::SSL::default_ca($crt);
    accepted( $new->( {} ), $good, 'the default CA of the system' );
    IO::Socket::SSL::default_ca(%saved);
}

# %conf is added to the configuration by the constructors, and $usedConf is the
# configuration they gave to the plugin
our ( %conf, $usedConf );

# The configuration is shared with the agents of the core
sub testConf {
    my ($new) = @_;
    foreach my $env ( undef, 'HTTPS_CA_FILE', 'PERL_LWP_SSL_VERIFY_HOSTNAME' )
    {
        local $ENV{ $env || 'T_UNUSED' } = 0;
        foreach my $ssl ( {}, { SSL_ca_file => $crt } ) {
            local %conf = (
                lwpOpts => {
                    timeout               => 7,
                    requests_redirectable => ['GET'],
                    ssl_opts              => { SSL_version => 'TLSv1_2' },
                },
            );
            my $ua = $new->($ssl);
            $ua->get("https://good.example:$port{https}/");
            is_deeply(
                $usedConf->{lwpOpts},
                {
                    timeout               => 7,
                    requests_redirectable => ['GET'],
                    ssl_opts              => { SSL_version => 'TLSv1_2' },
                },
                'lwpOpts is left untouched'
            );
            is_deeply(
                $usedConf->{lwpSslOpts},
                ( %$ssl ? { SSL_ca_file => $crt } : {} ),
                'lwpSslOpts is left untouched'
            );
        }

        # The same without any LWP option
        $new->(undef)->get("http://good.example:$port{http}/");
        is_deeply( [ grep { /^lwp/ and $usedConf->{$_} } keys %$usedConf ],
            [], 'no option was added' );
    }
}

# An URL without host is a failure like another
sub testSchemes {
    my ( $new, $redirects ) = @_;
    my $ua = $new->( {} );
    foreach my $url ( 'data:,x', 'mailto:a@b.example', 'javascript:1',
        'file:///x' )
    {
        foreach my $get (
            $url,
            ( $redirects ? "http://good.example:$port{http}/to/$url" : () )
          )
        {
            my $res = eval { $ua->get($get) };
            is( $@, '', "$get: no exception" );
            ok( ( $res and !$res->is_success ), "$get is refused" );
        }
    }
}

# Special ranges that LWPx::ParanoidAgent does not know
sub testRanges {
    my ($new) = @_;
    my $ua = $new->( {} );
    foreach my $ip (
        qw(100.64.0.1 100.127.255.254 168.63.129.16 192.0.0.1 192.0.0.254
        198.18.0.1 198.19.255.254 240.0.0.1 250.1.2.3 255.255.255.254)
      )
    {
        my $int = unpack 'N', pack 'C4', split /\./, $ip;
        local $checked{'range.example'} = $ip;
        @asked = ();
        refused( $ua, "http://$_/", "$_ ($ip)", 0 )
          foreach $ip, "$ip.", $int, 'range.example';
        is_deeply( \@asked, [], "$ip: no connection" );
    }
    foreach my $ip (
        qw(100.63.0.1 100.128.0.1 168.63.129.17 192.0.1.1 198.17.0.1
        198.20.0.1 198.51.100.7)
      )
    {
        ok( !$ua->_bad_host($ip), "$ip is still allowed" );
    }
    ok( !$ua->_bad_host('198.18.example.com'), 'names are not addresses' );
}

# These agents never use a proxy
sub testProxy {
    my ($new) = @_;
    local $ENV{http_proxy} = 'http://127.0.0.1:1/';
    my $url = "http://good.example:$port{http}/";
    accepted( $new->( {} ), $url, 'http_proxy is not used:' );
    local $ENV{PERL_LWP_ENV_PROXY} = 1;
    my $res = refused( $new->( {} ), $url, 'PERL_LWP_ENV_PROXY', 0 );
    like( $res->status_line, qr/proxies are not supported/, 'reason' );
}

sub testLog {
    my ($fetch) = @_;
    foreach my $case (@_[ 1 .. $#_ ]) {
        @T::Logger::lines = ();
        is( $fetch->("http://good.example:$port{http}/$case"),
            undef, "$case is refused" );
        my @l = grep { /(?:\?\[31m|\bx)/ } @T::Logger::lines;
        ok( scalar(@l), "$case is logged" ) or explain \@T::Logger::lines;
        ok( !( grep { /[^\x20-\x7E]/ } @T::Logger::lines ),
            "$case: no control character" );
        ok( !( grep { length > 350 } @T::Logger::lines ), "$case: short" );
    }
}

# Host header and SNI of the last request
sub lastNames {
    open my $fh, '<', $nameFile or die $!;
    my @l = <$fh>;
    chomp @l;
    return $l[-1];
}

# An SRV record gives an address, never the name of the certificate
sub testSrv {
    my ( $new, $filter ) = @_;
    my @ca    = ( SSL_ca_file => $crt );
    my $ua    = $new->( {@ca} );
    my $check = sub {
        my ( $ua, $name, $target, $token ) = @_;
        my $plugin = exchange( {} );
        $plugin->dnsResolver( T::Srv->new( $target, $port{https} ) );
        my ( $url, $srvUrl ) = $plugin->_dnsResolve($name);
        my $before = hits();
        my $sub =
          $plugin->validateMatrixToken( $url, $token || 'x', $ua, $srvUrl );
        return ( $sub, hits() - $before );
    };

    my ( $sub, $hits ) = $check->( $ua, 'good.example', 'srv.example' );
    is( $sub, '@alice:good.example', 'certificate of the Matrix name' );
    is( lastNames(), 'good.example good.example',
        'the Host header and SNI are the Matrix name' );

    ( $sub, $hits ) = $check->( $ua, 'victim.example', 'good.example' );
    is( $sub, undef, 'certificate of the SRV target only: refused' );

    # The address of the target is checked as any other
    foreach my $target ( $filter ? qw(private.example rebind4.example) : () ) {
        ( $sub, $hits ) = $check->( $ua, 'good.example', $target );
        is( $sub,  undef, "SRV target $target is refused" );
        is( $hits, 0,     "SRV target $target: no connection" );
    }

    # The Matrix name must not certify the host of a redirect
    foreach my $host (qw(wrong.example good.example)) {
        ( $sub, $hits ) = $check->(
            $ua, 'good.example', 'srv.example', "to-$host:$port{https}"
        );
        is( $sub,  undef, "redirect to $host is refused" );
        is( $hits, 1,     "redirect to $host is not followed" );
    }

    # Nor may it stay on the shared agent
    accepted( $ua, "https://good.example:$port{https}/", 'then, its own name' );
    refused( $ua, "https://wrong.example:$port{https}/", 'then, another name' );
    is( $ua->ssl_opts('SSL_verifycn_name'), undef, 'agent left untouched' );

    ( $sub, $hits ) = $check->(
        $new->( { @ca, verify_hostname => 0 } ),
        'victim.example', 'good.example'
    );
    is( $sub, '@alice:good.example', 'verify_hostname = 0 is still obeyed' );
}

sub testDowngrade {
    my ($new) = @_;
    my $ua = $new->( { SSL_ca_file => $crt } );

    # What LWP did before it had this option
    $ua->{allow_downgrade} = 1;
    my $good = "good.example:$port{https}/";
    accepted( $ua, "https://$good" . "to/https://$good", 'https to https' );
    refused( $ua, "https://$good" . "to/http://good.example:$port{http}/",
        'https to http', 1 );

    $ua = $new->( { SSL_ca_file => $crt, verify_hostname => 0 } );
    accepted( $ua, "https://127.0.0.1:$port{https}/", 'an address' );
    is( lastNames(), "127.0.0.1:$port{https} ", 'no SNI for an address' );
}

require Lemonldap::NG::Portal::Main;
require Lemonldap::NG::Portal::Plugins::MatrixTokenExchange;
{

    # One SRV record for every name
    package T::Srv;
    sub new { my ( $c, @srv ) = @_; return bless [@srv], $c }

    sub query {
        my ( $self, $name ) = @_;
        my $packet = Net::DNS::Packet->new( $name, 'SRV' );
        $packet->push( answer =>
              Net::DNS::RR->new("$name 60 SRV 0 0 $self->[1] $self->[0]") );
        return $packet;
    }

    package T::Exchange;
    our @ISA = ('Lemonldap::NG::Portal::Plugins::MatrixTokenExchange');
    sub new                 { return bless { conf => $_[1] }, $_[0] }
    sub conf                { return $_[0]->{conf} }
    sub logger              { return T::Logger->new }
    sub userLogger          { return T::Logger->new }
    sub _internalHostsCache { return $_[0]->{cache} ||= {} }
}

sub exchange {
    my ($opts) = @_;
    $usedConf = { ( $opts ? ( lwpSslOpts => $opts ) : () ), %conf };
    return T::Exchange->new($usedConf);
}

my %agents = (
    paranoid => sub {
        my $ua = exchange(@_)->_paranoidUa('');
        $ua->resolver( T::Resolver->new );
        $ua->whitelisted_hosts('127.0.0.1');
        return $ua;
    },
    clone => sub {
        my $plugin = exchange(@_);
        $plugin->paranoidUa->resolver( T::Resolver->new );
        return $plugin->_paranoidUa('127.0.0.1');
    },
);
foreach my $name ( sort keys %agents ) {
    subtest "addresses, $name" => sub { testAddresses( $agents{$name}, 1 ) };
    subtest "TLS, $name"       => sub { testTls( $agents{$name} ) };
    subtest "SRV, $name"       => sub { testSrv( $agents{$name}, 1 ) };
    subtest "downgrade, $name" => sub { testDowngrade( $agents{$name} ) };
    subtest "other protections, $name" => sub {
        testSchemes( $agents{$name}, 1 );
        testRanges( $agents{$name} );
        testProxy( $agents{$name} );
    };
    subtest "shared configuration, $name" => sub {
        testConf( $agents{$name} );
    };
}
subtest 'TLS, default agent of the library' => sub {
    testTls( sub { exchange(@_)->ua } );
    testConf( sub { exchange(@_)->ua } );
};
subtest 'SRV, default agent of the library' => sub {
    testSrv( sub { exchange(@_)->ua } );
};
subtest 'CA of lwpOpts, without lwpSslOpts' => sub {
    local %conf = ( lwpOpts => { ssl_opts => { SSL_ca_file => $crt } } );
    my $ua = exchange(undef)->ua;
    is( $ua->get("https://good.example:$port{https}/")->code, 200, 'used' );
    is( $ua->ssl_opts('verify_hostname'), 1, 'names are still checked' );
};
subtest 'parameters of the caller in the logs' => sub {
    my $plugin = exchange( {} );
    my $evil   = "x\nforged\e[31m" . 'A' x 1000;
    @T::Logger::lines = ();
    no warnings 'once';
    local *T::Exchange::oidc = sub { return bless {}, 'T::Oidc' };
    my $opts = {};
    local *T::Oidc::rpOptions = sub { return { rp => $opts } };
    local *T::Req::param = sub {
        my ( $self, $name ) = @_;
        return $name =~ /^(?:client_id|scope)$/ ? undef : $evil;
    };
    local *T::Req::parameters =
      sub { return Hash::MultiValue->new( scope => 'openid' ) };
    local *T::Req::data       = sub { return {} };
    my $req = bless {}, 'T::Req';
    $plugin->validateAudience( $req, 'rp', { audience => $evil } );

    foreach my $mapping ( 'mail', '' ) {
        $opts->{oidcRPMetaDataOptionsTokenXMatrixUser} = $mapping;
        $plugin->validateAudience( $req, 'rp', { rp => 'rp' } );
    }
    $plugin->getUid( $req, 'rp', 'token' );
    is( scalar( grep { /forged/ } @T::Logger::lines ), 5, 'all were logged' )
      or explain \@T::Logger::lines;
    ok( !( grep { /[^\x20-\x7E]/ or length > 350 } @T::Logger::lines ),
        'on a short line' );
};

done_testing();
