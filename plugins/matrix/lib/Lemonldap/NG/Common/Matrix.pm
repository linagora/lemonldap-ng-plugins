package Lemonldap::NG::Common::Matrix;

use strict;
use HTTP::Response;
use JSON;
use Lemonldap::NG::Common::FormEncode;
use Lemonldap::NG::Common::UserAgent;
use Mouse::Role;
use Net::DNS;
use Regexp::Common 'net';
use Regexp::Common::URI::RFC2396 '$hostname';

# Check [IPv6]:port, [IPv6], IPv4:port or IPv4. Captures IP and port.
# IPv6 literals must be bracketed, as required by the Matrix specification.
my $isIpLiteral = qr/^(\[$RE{net}{IPv6}\]|$RE{net}{IPv4})(?::(\d+))?$/;

# Check hostname:port or hostname. Captures hostname and port
my $isHostname = qr/^($hostname)(?::(\d+))?$/;

# A .well-known or userinfo answer is a few hundred bytes
use constant MAX_RESPONSE_SIZE => 65536;

has ua => (
    is      => 'rw',
    lazy    => 1,
    builder => sub {

        # TODO : LWP options to use a proxy for example
        my $ua = Lemonldap::NG::Common::UserAgent->new( $_[0]->_lwpConf );
        $ua->env_proxy();
        return $_[0]->_guardUa($ua);
    }
);

has dnsResolver => (
    is      => 'rw',
    lazy    => 1,
    builder => sub {
        return Net::DNS::Resolver->new;
    }
);

# TLS options from lwpSslOpts. The environment (PERL_LWP_SSL_VERIFY_HOSTNAME,
# HTTPS_CA_*) must not turn the verification off. LWP writes these defaults
# into the hash it is given, which is the configuration itself for the agents
# of the core: when they are set, a 0 may not be the administrator's.
sub _sslOpts {
    my ( $self, $default ) = @_;
    my $conf = $self->{conf}->{lwpSslOpts} || $default;
    my %opts = ref $conf eq 'HASH' ? %$conf : ();
    $opts{verify_hostname} = 1
      if !defined $opts{verify_hostname}
      or grep { exists $ENV{$_} }
      qw(PERL_LWP_SSL_VERIFY_HOSTNAME HTTPS_CA_FILE HTTPS_CA_DIR);
    return \%opts;
}

# Configuration to give to Lemonldap::NG::Common::UserAgent, which writes in
# lwpOpts and lwpSslOpts. These are shared with the agents of the core: give
# copies. As there, ssl_opts in lwpOpts is used without lwpSslOpts.
sub _lwpConf {
    my ($self) = @_;
    my $conf = $self->{conf} || {};
    my %opts = %{ $conf->{lwpOpts} || {} };
    foreach ( values %opts ) {
        $_ = ref $_ eq 'HASH' ? {%$_} : ref $_ eq 'ARRAY' ? [@$_] : $_;
    }
    return { %$conf, lwpOpts => \%opts, lwpSslOpts => $self->_sslOpts( $opts{ssl_opts} ) };
}

# Bound what a Matrix server can make the given agent read. To be applied again
# on a clone: LWP::UserAgent::clone drops the handlers.
#
# Net::HTTP decodes a gzip transfer coding itself, buffering the whole body
# outside max_size. Refuse any transfer coding but chunked before the body is
# read; LWP moves the header to Client-Transfer-Encoding. LWPx::ParanoidAgent
# always advertises "TE: gzip", whatever send_te says: only this check counts.
sub _guardUa {
    my ( $self, $ua ) = @_;
    $ua->max_size(MAX_RESPONSE_SIZE);
    $ua->add_handler(
        response_header => sub {
            my ($resp) = @_;
            my $te = lc( $resp->header('Client-Transfer-Encoding') // '' );
            $te =~ s/\s+//g;
            die "unsupported Transfer-Encoding: $te\n"
              if length $te and $te !~ /\A(?:chunked,?)+\z/;
        }
    );
    return $ua;
}

# Agent for a server found by an SRV record: the address comes from the DNS,
# which nothing authenticates, but the certificate must be the one of the Matrix
# name. That name only holds for this connection, so redirects are not followed;
# the specification has none here. To be used for a single request.
sub _srvUa {
    my ( $self, $ua, $name ) = @_;
    $ua = $self->_guardUa( $ua->clone );

    # Never shared with the original agent, whatever clone() does
    $ua->{ssl_opts} = {
        %{ $ua->{ssl_opts} || {} },
        SSL_hostname      => $name,
        SSL_verifycn_name => $name,
    };
    $ua->max_redirect(0);
    return $ua;
}

# GET a small JSON document. A truncated, oversized or compressed answer is
# replaced by an error response, so that callers handle it as any other HTTP
# failure. The content of a successful response is to be read as is, never
# through decoded_content, which would decompress it in memory.
#
# $srvUrl is the base URL of the SRV target to connect to, if any. The host of
# $url stays the one to authenticate.
sub _getDocument {
    my ( $self, $ua, $url, $srvUrl ) = @_;
    my ( $target, @headers ) = ($url);
    if ($srvUrl) {
        my ( $name, $path ) = $url =~ m{\Ahttps://([^/:]+)(?::\d+)?/(.*)\z}s
          or return HTTP::Response->new( 500, 'Bad URL for an SRV target' );
        $ua = $self->_srvUa( $ua, $name );
        ( $target = $srvUrl ) =~ s{/*\z}{/$path};
        @headers = ( Host => $name );
    }
    my $resp =
      $ua->get( $target, 'Accept-Encoding' => 'identity', @headers );
    return $resp unless $resp->is_success;

    my $ce = $resp->header('Content-Encoding') // '';
    my $why;
    if ( my $aborted = $resp->header('Client-Aborted') ) {
        $why = 'response aborted: ' . ( $resp->header('X-Died') // $aborted );
    }
    elsif ( length $ce and lc($ce) ne 'identity' ) {
        $why = "unexpected Content-Encoding: $ce";
    }
    elsif ( length( $resp->content ) > MAX_RESPONSE_SIZE ) {
        $why = 'response too large';
    }
    return $resp unless $why;

    # The query string may hold a token
    $url =~ s/\?.*//s;
    $why = $self->_logExcerpt($why);
    $self->logger->warn(
        'Ignoring answer from ' . $self->_logExcerpt($url) . ": $why" );
    return HTTP::Response->new( 502, $why );
}

# What a remote server sent, short and on a single line
sub _logExcerpt {
    my ( $self, $text ) = @_;
    $text = substr( $text // '', 0, 200 );
    $text =~ s/[^\x20-\x7E]/?/g;
    return $text;
}

# Parse a Matrix server name. Return (host, port, is_ip_literal) or an empty
# list. Ports are checked here so that every caller rejects malformed names.
sub _parseServerName {
    my ( $self, $name ) = @_;

    my ( $host, $port, $isIp );
    if ( $name =~ $isIpLiteral ) {
        ( $host, $port, $isIp ) = ( $1, $2, 1 );
    }
    elsif ( $name =~ $isHostname ) {
        ( $host, $port, $isIp ) = ( $1, $2, 0 );
    }
    else {
        $self->logger->error( "Bad hostname " . $self->_logExcerpt($name) );
        return;
    }

    if ( defined $port and ( $port < 1 or $port > 65535 ) ) {
        $self->logger->error(
            "Bad port in Matrix server name " . $self->_logExcerpt($name) );
        return;
    }
    return ( $host, $port, $isIp );
}

# MATRIX SERVER RESOLUTION
#
# main method: serverResolve
#
# The host of the returned URL is always the name that the certificate must
# match. When an SRV record gives another host to connect to, its URL is the
# second value: a caller that ignores it may fail to connect, but never trusts a
# name chosen by the DNS.

sub serverResolve {
    my ( $self, $name, $ua ) = @_;
    $ua ||= $self->ua;

    my ( $host, $port, $isIp ) = $self->_parseServerName($name);
    return unless defined $host;

    # From Matrix spec 1.9
    #
    # If the hostname is an IP literal, then that IP address should be used,
    # together with the given port number, or 8448 if no port is given.
    return "https://$host:" . ( defined $port ? $port : '8448' ) . '/'
      if $isIp;

    # If the hostname is not an IP literal, and the server name includes an
    # explicit port, resolve the hostname to an IP address using CNAME, AAAA
    # or A records
    return "https://$host:$port/" if defined $port;

    # If the hostname is not an IP literal, a regular HTTPS request is made
    # to https://<hostname>/.well-known/matrix/server. An invalid response,
    # including one that _getDocument refuses to read, counts as no
    # .well-known: the specification then goes on with SRV records.
    my $resp =
      $self->_getDocument( $ua, "https://$host/.well-known/matrix/server" );
    if ( $resp->is_success ) {
        my $content = eval { JSON::from_json( $resp->content ) };
        unless ($@) {
            if ( ref($content) and ref($content) eq 'HASH' ) {
                my $delegated = $content->{'m.server'};
                if ( defined $delegated and !ref $delegated ) {
                    my ( $delegatedHost, $delegatedPort, $delegatedIsIp ) =
                      $self->_parseServerName($delegated);
                    return unless defined $delegatedHost;

                    # If <delegated_hostname> is an IP literal, then that IP
                    # address should be used together with the
                    # <delegated_port> or 8448 if no port is provided
                    return "https://$delegatedHost:"
                      . ( defined $delegatedPort ? $delegatedPort : '8448' )
                      . '/'
                      if $delegatedIsIp;

                    # If <delegated_hostname> is not an IP literal, and
                    # <delegated_port> is present, an IP address is discovered
                    # by looking up CNAME, AAAA or A records for
                    # <delegated_hostname>
                    return "https://$delegatedHost:$delegatedPort/"
                      if defined $delegatedPort;

                    # ALL NEXT CASES ARE EXACTLY THE SAME DNS SEARCH THAN IF
                    # NO .well-known IS VALID BUT USING ${delegatedHost}
                    # INSTEAD OF ${host}

                    # If <delegated_hostname> is not an IP literal and no
                    # <delegated_port> is present, an SRV record is looked up
                    # for _matrix-fed._tcp.<delegated_hostname>. This may
                    # result in another hostname (to be resolved using AAAA or
                    # A records) and port.
                    #
                    # [Deprecated] If <delegated_hostname> is not an IP
                    # literal, no <delegated_port> is present, and a
                    # _matrix-fed._tcp.<delegated_hostname> SRV record was not
                    # found, an SRV record is looked up for
                    # _matrix._tcp.<delegated_hostname>. This may result in
                    # another hostname # (to be resolved using AAAA or A
                    # records) and port.
                    #
                    # If no SRV record is found, an IP address is resolved
                    # using CNAME, # AAAA or A records. Requests are then made
                    # to the resolve IP address # and a port of 8448, using a
                    # Host header of <delegated_hostname>
                    return $self->_dnsResolve($delegatedHost);
                }
            }
        }
    }
    return $self->_dnsResolve($host);
}

sub _dnsResolve {
    my ( $self, $name ) = @_;
    my @res;

    # If the /.well-known request resulted in an error response, a server is
    # found by resolving an SRV record for _matrix-fed._tcp.<hostname>. This
    # may result in a hostname (to be resolved using AAAA or A records) and
    # port
    @res = $self->dnsSrvResolve("_matrix-fed._tcp.$name");

    # [Deprecated] If the /.well-known request resulted in an error response,
    # and a _matrix-fed._tcp.<hostname> SRV record was not found, a server is
    # found by resolving an SRV record for _matrix._tcp.<hostname>
    @res = $self->dnsSrvResolve("_matrix._tcp.$name") unless @res;

    # "The target server must present a valid certificate for <hostname>", not
    # for the SRV target
    if (@res) {
        my ($port) = $res[0] =~ m{:(\d+)/\z};
        my $url = "https://$name:$port/";
        return wantarray ? ( $url, $res[0] ) : $url;
    }

    # If the /.well-known request returned an error response, and the
    # SRV record was not found, an IP address is resolved using CNAME,
    # AAAA and A records. Requests are made to the resolved IP address
    # using port 8448 and a Host header containing the <hostname>
    if ( rr($name) ) {
        return "https://$name:8448/";
    }
    else {
        $self->logger->error(
            "Unable to resolve Matrix name " . $self->_logExcerpt($name) );
        return;
    }
}

# URLs of the SRV targets: where to connect, not which name to authenticate
sub dnsSrvResolve {
    my ( $self, $name ) = @_;
    my $reply = $self->dnsResolver->query( $name, 'SRV' );
    return unless $reply;

    my @res;
    foreach my $rr (
        sort { $a->priority <=> $b->priority }
        grep { $_->type eq 'SRV' } $reply->answer
      )
    {
        my $target = $rr->target;
        my $port   = $rr->port;
        next unless defined $target and defined $port;
        next if $target eq '.';    # service not available

        # DNS returns fully qualified names
        $target =~ s/\.$//;

        # An SRV target has no port and no bracket syntax of its own. Reuse
        # the server name parser to reject impossible records and to bracket
        # IPv6 targets.
        my ($host) = $self->_parseServerName( $target . ':' . $port );
        next unless defined $host;

        push @res, "https://$host:$port/";
    }
    return @res;
}

# MATRIX TOKEN VALIDATION
#
# main method: validateMatrixToken

sub validateMatrixToken {
    my ( $self, $matrixBaseUrl, $accessToken, $ua, $srvUrl ) = @_;
    $ua ||= $self->ua;
    $matrixBaseUrl =~ s#/+$##;
    my $server = $self->_logExcerpt($matrixBaseUrl);
    my $resp   = $self->_getDocument( $ua,
        "$matrixBaseUrl/_matrix/federation/v1/openid/userinfo?"
          . build_urlencoded( access_token => $accessToken ), $srvUrl );
    if ( $resp->is_success ) {
        my $content = eval { JSON::from_json( $resp->content ) };
        if ($@) {
            $self->logger->error(
                "Bad response from $server: " . $self->_logExcerpt($@) );
            return;
        }
        if ( ref $content eq 'HASH' and my $sub = $content->{sub} ) {
            # Historical user ID grammar (printable ASCII localpart, no colon),
            # minus "@" so that a localpart never looks like a mail address
            unless ( $sub =~
                /^\@([\x21-\x39\x3B-\x3F\x41-\x7E]+):([A-Za-z0-9.\-:\[\]]+)\z/ )
            {
                $self->logger->error(
                    "Bad 'sub' received from $server: "
                      . $self->_logExcerpt($sub) );
                return;
            }
            return wantarray ? ( $sub, $1, $2 ) : $sub;
        }
        else {
            $self->logger->error(
                "Bad response from $server: "
                  . $self->_logExcerpt( $resp->content ) );
            return;
        }
    }
    else {
        $self->userLogger->error(
            "Matrix token refused by $server: "
              . $self->_logExcerpt( $resp->status_line ) );
        return;
    }
}

1;
__END__

=head1 NAME

=encoding utf8

Lemonldap::NG::Common::Matrix - Library to interact with Matrix servers

=head1 SYNOPSIS

    use Mouse;
    with 'Lemonldap::NG::Common::Matrix';
    #
    # Server resolution
    #
    my ( $baseUrl, $srvUrl ) = $self->serverResolve('matrix.org');
    # Gives: https://matrix-federation.matrix.org:443/
    #
    # Token validation
    #
    my $subject =
        $self->validateMatrixToken( $baseUrl, 'federationToken', undef, $srvUrl );
    # or
    my ( $subject, $username, $domain) =
        $self->validateMatrixToken( $baseUrl, 'federationToken', undef, $srvUrl );
    # Gives the Matrix address of this user


=head1 DESCRIPTION

Lemonldap::NG::Common::Matrix is a L<Mouse::Role> that provides additional
methods to interact with Matrix servers.

=head1 METHODS

=head2 serverResolve

Return the base URL corresponding to the given Matrix "Servername", following
L<Matrix specifications|https://spec.matrix.org/v1.9/server-server-api/#server-discovery>

IPv6 literals must be bracketed (C<[2001:db8::1]>), and an explicit port must
be between 1 and 65535. A malformed name is logged and returns C<undef>.

An optional second argument is the L<LWP::UserAgent> to use instead of C<ua>.

In list context, a second value is returned when the server was found by an SRV
record: the URL of the SRV target, to be given to C<validateMatrixToken>. The
first one keeps the Matrix name, which the certificate must match.

=head2 validateMatrixToken

Verify the given "federation token" and return the matrix address.

An optional third argument is the L<LWP::UserAgent> to use instead of C<ua>, and
an optional fourth one the second value returned by C<serverResolve>.

The "federation token" isn't the Matrix C<access_token> but a token that user
can get by calling C</_matrix/client/v3/user/$USER_ID/openid/request_token>
on its Matrix server.

Both methods refuse to read an answer that is compressed or larger than 64 KiB.
A given agent should also have a C<max_size>, as C<ua> has.

=head1 SEE ALSO

L<Lemonldap::NG::Manager>, L<Lemonldap::NG::Portal>, L<Lemonldap::NG::Handler>

=head1 AUTHORS

=over

=item Xavier Guimard L<yadd@debian.org>

=back

=head1 BUG REPORT

Use OW2 system to report bug or ask for features:
L<https://gitlab.ow2.org/lemonldap-ng/lemonldap-ng/issues>

=head1 DOWNLOAD

Lemonldap::NG is available at
L<https://lemonldap-ng.org/download>

=head1 COPYRIGHT AND LICENSE

See COPYING file for details.

This library is free software; you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation; either version 2, or (at your option)
any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see L<http://www.gnu.org/licenses/>.

=cut
