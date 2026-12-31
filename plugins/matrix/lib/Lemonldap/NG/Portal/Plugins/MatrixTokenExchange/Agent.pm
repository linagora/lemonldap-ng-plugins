package Lemonldap::NG::Portal::Plugins::MatrixTokenExchange::Agent;

# LWPx::ParanoidAgent checks the addresses of a host, then gives its name to
# the socket too. Current IO::Socket::IP prefers the name and resolves it
# again, IPv6 included, so the connection could go to an address that was never
# checked. This subclass only connects to the checked address. It is private to
# this plugin: nothing changes for the other users of LWPx::ParanoidAgent.

use strict;
use HTTP::Date qw(time2str);
use HTTP::Response;
use LWPx::ParanoidAgent;
use LWPx::Protocol::http_paranoid;
use LWPx::Protocol::https_paranoid;

our $VERSION = '2.23.0';
our @ISA     = ('LWPx::ParanoidAgent');

# Addresses that LWPx::ParanoidAgent does not refuse by itself
our @BLOCKED = (
    qr/^100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+$/,    # RFC 6598
    qr/^192\.0\.0\.\d+$/,                                       # RFC 6890
    qr/^198\.1[89]\.\d+\.\d+$/,                                 # RFC 2544
    qr/^(?:24\d|25[0-5])\.\d+\.\d+\.\d+$/,    # RFC 1112, reserved
    qr/^168\.63\.129\.16$/,                   # Azure platform
);

sub new {
    my ( $class, %args ) = @_;
    return $class->SUPER::new( blocked_hosts => [@BLOCKED], %args );
}

# The parent dies on an URL without host, like a redirect to "data:"
sub request {
    my ( $self, $request, @args ) = @_;
    local $SIG{__DIE__};
    my $response = eval { $self->SUPER::request( $request, @args ) };
    return $response || $self->_failure( $request, $@ || 'no answer' );
}

# Recent versions of LWP already refuse to leave https. Without a certificate,
# nothing would tell who answers.
sub redirect_ok {
    my ( $self, $request, $response ) = @_;
    return 0
      if $response->request->uri->scheme eq 'https'
      and ( $request->uri->scheme // '' ) ne 'https';
    return $self->SUPER::redirect_ok( $request, $response );
}

sub _failure {
    my ( $self, $request, $error ) = @_;
    $error =~ s/ at .* line \d+.*//s;
    chomp $error;
    my $response = HTTP::Response->new( 500, $error );
    $response->request($request);
    return $response;
}

# Same as the parent's, with the protocol classes below. Any problem, like a
# method that a future LWPx::ParanoidAgent would drop, ends in an error
# response.
sub send_request {
    my ( $self, $request, $arg, $size ) = @_;
    local $SIG{__DIE__};

    my $response = eval {
        my $url    = $request->uri;
        my $scheme = $url->scheme // '';
        die "only http and https are supported\n"
          unless $scheme =~ /\Ahttps?\z/;
        die "proxies are not supported\n"        if $self->_need_proxy($url);
        die "IPv6 addresses are not supported\n" if $url->host =~ /:/;

        # The parent works on whole seconds and gives up when one is left: with
        # a timeout of 1 it never reads anything
        my $class = __PACKAGE__ . "::$scheme";
        $class->new( $scheme, $self )
          ->request( $request, undef, $arg, $size, $self->timeout + 2 );
    };
    my $error = $@ || ( $response ? $response->header('X-Died') : 'no answer' );
    $response = $self->_failure( $request, $error ) if $error;
    $response->request($request);
    $response->header( 'Client-Date' => time2str(time) );
    $self->run_handlers( 'response_done', $response );
    return $response;
}

# Last step before the connection: $cnf holds the final socket options.
# Returns the time when the exchange must be over.
sub _pin {
    my ($cnf) = @_;
    my $byte  = qr/(?:0|[1-9][0-9]{0,2})/;
    my $ip    = $cnf->{PeerAddr} // '';
    die "no checked address to connect to\n"
      unless $ip =~ /\A$byte(?:\.$byte){3}\z/;

    # The certificate is still the one of the name: the host of the URL, or the
    # Matrix name when an SRV record gave that host. SNI is not for addresses.
    my $name = $cnf->{SSL_hostname} // $cnf->{PeerHost};
    $cnf->{SSL_verifycn_name} //= $name if defined $name;
    $cnf->{SSL_hostname} = ''
      if ( $cnf->{SSL_hostname} // '' ) =~ /\A[\d.]+\z/;
    $cnf->{PeerHost} = $ip;

    my $end  = $LWPx::Protocol::http_paranoid::TOO_LATE;
    my $left = $end ? $end - time : $cnf->{Timeout} || 10;
    die "timeout\n" if $left <= 0;
    $cnf->{Timeout} = $left;
    return time + $left;
}

# How long a socket may wait for data
sub _wait {
    my ( $end, $timeout ) = @_;
    my $left = $end - time;
    die "read timeout\n" if $left <= 0;
    return ( $timeout and $timeout < $left ) ? $timeout : $left;
}

package Lemonldap::NG::Portal::Plugins::MatrixTokenExchange::Agent::http;
our @ISA = ('LWPx::Protocol::http_paranoid');

package Lemonldap::NG::Portal::Plugins::MatrixTokenExchange::Agent::http::Socket;
our @ISA = ('LWPx::Protocol::http_paranoid::Socket');

sub configure {
    my ( $self, $cnf ) = @_;
    ${*$self}{llng_end} =
      Lemonldap::NG::Portal::Plugins::MatrixTokenExchange::Agent::_pin($cnf);
    return $self->SUPER::configure($cnf);
}

sub can_read {
    my ( $self, $timeout ) = @_;
    return $self->SUPER::can_read(
        Lemonldap::NG::Portal::Plugins::MatrixTokenExchange::Agent::_wait(
            ${*$self}{llng_end}, $timeout
        )
    );
}

package Lemonldap::NG::Portal::Plugins::MatrixTokenExchange::Agent::https;
our @ISA = ('LWPx::Protocol::https_paranoid');

# The parent turns the verification off without verify_hostname, and only knows
# the CA directory of Debian. Do as LWP does: the certificate is checked unless
# SSL_verify_mode is 0, and IO::Socket::SSL finds the default CA.
sub _extra_sock_opts {
    my ($self) = @_;
    my %opts = %{ $self->{ua}->{ssl_opts} || {} };
    if ( delete $opts{verify_hostname} ) {
        $opts{SSL_verify_mode} ||= 1;
        $opts{SSL_verifycn_scheme} = 'www';
    }
    else {
        $opts{SSL_verify_mode} //= 1;
        $opts{SSL_verifycn_scheme} = 'none';
    }
    return %opts;
}

package Lemonldap::NG::Portal::Plugins::MatrixTokenExchange::Agent::https::Socket;
our @ISA = ('LWPx::Protocol::https_paranoid::Socket');

sub configure {
    my ( $self, $cnf ) = @_;
    ${*$self}{llng_end} =
      Lemonldap::NG::Portal::Plugins::MatrixTokenExchange::Agent::_pin($cnf);
    return $self->SUPER::configure($cnf);
}

sub can_read {
    my ( $self, $timeout ) = @_;
    return $self->SUPER::can_read(
        Lemonldap::NG::Portal::Plugins::MatrixTokenExchange::Agent::_wait(
            ${*$self}{llng_end}, $timeout
        )
    );
}

1;
