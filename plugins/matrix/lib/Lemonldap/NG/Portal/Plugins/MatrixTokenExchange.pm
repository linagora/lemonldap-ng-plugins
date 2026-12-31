package Lemonldap::NG::Portal::Plugins::MatrixTokenExchange;

use strict;
use JSON ();
use Mouse;
use Plack::Util;
use Lemonldap::NG::Portal::Main::Constants qw(PE_SENDRESPONSE);

extends 'Lemonldap::NG::Portal::Lib::OIDCTokenExchange';

with 'Lemonldap::NG::Common::Matrix';

# A refusal decided by _checkTarget() is final: send it, do not try the other
# plugins
sub tokenExchange {
    my ( $self, $req, $rp ) = @_;
    delete $req->data->{matrixRefusal};

    # LLNG older than 2.24 rotates the new refresh token at once, then returns
    # the replaced one, which no longer works. The new one would stay in the
    # store after a refusal. The rotation starts at the first refresh instead.
    my $rotation  = 'oidcRPMetaDataOptionsRefreshTokenRotation';
    my $rpOptions = $self->oidc->rpOptions;
    my $audience  = scalar $req->param('audience') || '';
    my ($target)  = grep {
        length $audience
          and ( $rpOptions->{$_}->{oidcRPMetaDataOptionsClientID} // '' ) eq
          $audience
    } keys %$rpOptions;
    my $opts = $rpOptions->{ $target // $rp };
    local $opts->{$rotation} = 0
      if $opts->{$rotation} and !$self->can('_grantedScope');

    my $res   = $self->SUPER::tokenExchange( $req, $rp );
    my $error = delete $req->data->{matrixRefusal};
    unless ($error) {
        $self->_dropRefusedToken( $req->response ) if $res == PE_SENDRESPONSE;
        return $res;
    }
    $req->response( $self->oidc->sendOIDCError( $req, $error, 400 ) );
    return PE_SENDRESPONSE;
}

# LLNG older than 2.24 creates the refresh token first, and adds it even to an
# error response: neither the answer nor the session must keep it
sub _dropRefusedToken {
    my ( $self, $res ) = @_;
    return if $self->can('_grantedScope') or !$res or $res->[0] == 200;

    my $json = eval { JSON::from_json( $res->[2]->[0] ) };
    return unless ref $json eq 'HASH';
    my $id = delete $json->{refresh_token} or return;
    my $body = JSON::to_json($json);
    utf8::downgrade( $body, 1 );
    $res->[2] = [$body];
    Plack::Util::header_set( $res->[1], 'Content-Length', length $body );

    # Not getRefreshToken(), which would leave the local cache
    my $session = $self->oidc->getOpenIDConnectSession( $id, 'refresh_token' )
      or return;
    $self->logger->error('Unable to remove the refresh token of a refusal')
      unless $session->remove;
}

sub validateAudience {
    my ( $self, $req, $rp, $target, $requestedTokenType ) = @_;

    if ( $requestedTokenType and $requestedTokenType ne 'access_token' ) {
        $self->logger->debug("Requested token isn't declared as access_token");
        return 0;
    }

    unless ( $target->{rp} ) {
        $self->logger->debug(
            "Token exchange request for an unexistent RP "
              . $self->_logExcerpt( $target->{audience} ) );
        return 0;
    }

    return 0 unless $self->_checkParameters( $req, $rp, $target );

    # Matrix OpenID tokens are handed to widgets and integration managers, so
    # without a client secret anyone holding one could exchange it. Neither the
    # caller nor the target may be a public client: a public RP listed in a
    # confidential RP's TokenXAuthorizedRP would otherwise exchange tokens with
    # no secret (GHSA-x42c).
    for my $r ( $rp, $target->{rp} ) {
        if ( $self->oidc->rpOptions->{$r}->{oidcRPMetaDataOptionsPublic} ) {
            $self->logger->warn(
                "Matrix token exchange refused: $r is a public client");
            return 0;
        }
    }

    # Getting tokens for another RP needs that RP's consent, as in core
    # InternalTokenExchange
    if ( $target->{rp} ne $rp ) {
        my $callers = $self->oidc->rpOptions->{ $target->{rp} }
          ->{oidcRPMetaDataOptionsTokenXAuthorizedRP} // '';
        unless ( grep { $_ eq $rp } split /[,;\s]+/, $callers ) {
            $self->logger->debug(
                "Token exchange for an unauthorized RP ($rp => $target->{rp})");
            return 0;
        }
    }

    # Any Matrix server can vouch for any user it likes, so the allowlist is
    # checked on every request, and an empty allowlist authorizes no server
    my $opts = $self->oidc->rpOptions->{ $target->{rp} };
    my $list = $opts->{oidcRPMetaDataOptionsTokenXAuthorizedMatrix};
    my $mailMapping =
      ( $opts->{oidcRPMetaDataOptionsTokenXMatrixUser} // '' ) eq 'mail';
    my $subject_issuer = $req->param('subject_issuer');
    unless ($subject_issuer) {
        $self->logger->debug('Request without subject_issuer');
        return 0;
    }

    # A server name with a port or an IP literal is no mail domain
    if ( $mailMapping
        and $subject_issuer !~
        /^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:[a-z]{2,}|xn--[a-z0-9-]+)\z/i )
    {
        $self->logger->debug(
            "Matrix server "
              . $self->_logExcerpt($subject_issuer)
              . " is not a domain name" );
        return 0;
    }

    my @servers = split /[,;\s]+/, $list // '';
    my $wildcard = grep { $_ eq '*' } @servers;
    if ( $wildcard and !$mailMapping and !$self->_wildcardWarned->{ $target->{rp} }++ )
    {
        $self->logger->warn( "\"*\" in TokenXAuthorizedMatrix of $target->{rp}"
              . ' is ignored unless TokenXMatrixUser is "mail"' );
    }

    # "*" is only safe when the user is looked up by its full address: each
    # server then only reaches the users of its own domain
    my $listed = grep { lc($_) eq lc($subject_issuer) } @servers;
    unless ( $listed or ( $wildcard and $mailMapping ) ) {
        $self->logger->debug(
            "Token exchange for an unauthorized Matrix server ("
              . $self->_logExcerpt($subject_issuer)
              . " => $target->{rp})"
        );
        return 0;
    }
    $req->data->{matrixMailMapping} = $mailMapping;
    $req->data->{matrixTargetRp}    = $target->{rp};

    # The internal allowlist is only for explicitly listed servers. A server
    # accepted through "*" is chosen by the caller; applying the allowlist to
    # it would let anyone reach an allowlisted internal IP from any domain.
    $req->data->{matrixInternalHosts} =
      $listed
      ? ( $opts->{oidcRPMetaDataOptionsTokenXMatrixInternalHosts} // '' )
      : '';
    return 1;
}

# Refuse ambiguous requests, whatever the version of LLNG. Nothing is issued yet
# when this is called.
sub _checkParameters {
    my ( $self, $req, $rp, $target ) = @_;

    # RFC 6749 section 3.2: no parameter may be repeated, except these two
    # (RFC 8693 section 2.1).
    #
    # keys() repeats the names. A public client gets here without any secret:
    # do not look up each name, param() reads all of them each time.
    my %seen;
    foreach my $name ( $req->parameters->keys ) {
        next if $name =~ /\A(?:audience|resource)\z/;
        next unless $seen{$name}++;
        $self->userLogger->warn( 'Matrix token exchange refused: repeated '
              . $self->_logExcerpt($name) );
        return 0;
    }

    # RFC 6749 section 3.3: scopes are ASCII. A no-break space stuck to a name
    # escapes the scope rules, but a resource server may split on it.
    if ( ( scalar $req->param('scope') // '' ) =~ /[^\x20-\x7E\t\r\n]/ ) {
        $self->userLogger->warn('Matrix token exchange refused: bad scope');
        return 0;
    }

    # The tokens must belong to the RP whose rules are evaluated.
    foreach my $check (
        [ client_id => $rp,           scalar $req->param('client_id') ],
        [ audience  => $target->{rp}, $target->{audience} ],
      )
    {
        my ( $name, $owner, $value ) = @$check;
        next unless defined $value and length $value;
        my $expected =
          $self->oidc->rpOptions->{$owner}->{oidcRPMetaDataOptionsClientID};
        next if defined $expected and $value eq $expected;
        $self->userLogger->warn( "Matrix token exchange refused: $name "
              . $self->_logExcerpt($value)
              . " is not the one of $owner" );
        return 0;
    }
    return 1;
}

has _wildcardWarned => ( is => 'ro', default => sub { {} } );

# Every Matrix server, listed or accepted through "*", is chosen by the
# caller, and so are the hosts its .well-known, SRV target and redirects
# point to: resolve and fetch them with the paranoid agent, which refuses
# internal addresses at connect time.
has paranoidUa => (
    is      => 'rw',
    lazy    => 1,
    builder => sub {
        my $self = shift;
        require Lemonldap::NG::Portal::Plugins::MatrixTokenExchange::Agent;

        # LWPx::ParanoidAgent has no proxy support. lwpSslOpts is used, so a
        # private CA still works; lwpOpts only contributes its timeout.
        my $lwpOpts = $self->conf->{lwpOpts} || {};
        my %opts    = (
            agent    => "LemonLDAP-NG/$Lemonldap::NG::Portal::Main::VERSION ",
            timeout  => $lwpOpts->{timeout} || 10,
            ssl_opts => $self->_sslOpts,
        );
        my $ua =
          Lemonldap::NG::Portal::Plugins::MatrixTokenExchange::Agent->new(
            %opts);
        return $self->_guardUa($ua);
    }
);

has _internalHostsCache => ( is => 'ro', default => sub { {} } );

# Clone the paranoid agent and allow the RP's configured internal hosts.
# A hostname is resolved here so the private A records the agent will check
# are whitelisted too; whitelisting only the name would still block them.
sub _paranoidUa {
    my ( $self, $allowlist ) = @_;
    my @entries = grep { length } split /[,;\s]+/, $allowlist // '';
    return $self->paranoidUa unless @entries;

    # clone() keeps max_size and the blocked hosts, but not the handlers
    my $ua = $self->_guardUa( $self->paranoidUa->clone );
    $ua->whitelisted_hosts( $self->_internalWhitelist(@entries) );
    return $ua;
}

# Resolve the allowlist once and cache the result briefly: the agent rechecks
# every resolved IP, so a hostname must contribute both its name and its A
# records. Entries are IPv4 addresses or hostnames; IPv6 is not filtered by
# LWPx::ParanoidAgent, so it is logged and ignored.
sub _internalWhitelist {
    my ( $self, @entries ) = @_;
    my $key = join "\0", @entries;
    my $now = time;
    if ( my $cached = $self->_internalHostsCache->{$key} ) {
        return @{ $cached->{hosts} } if $now - $cached->{at} < 60;
    }

    my @whitelist;
    my $resolver = $self->paranoidUa->resolver;
    for my $entry (@entries) {
        if ( $entry =~ /^\[[0-9a-f:.]+\]$/i ) {
            $self->logger->warn(
"Matrix internal allowlist: IPv6 entry $entry ignored (only IPv4 is filtered)"
            );
            next;
        }
        push @whitelist, $entry;
        next if $entry =~ /^\d{1,3}(?:\.\d{1,3}){3}$/;

        my $reply = $resolver->query( $entry, 'A' );
        my @addresses =
          $reply ? map { $_->address } grep { $_->type eq 'A' } $reply->answer
          : ();
        unless (@addresses) {
            $self->logger->warn(
                "Matrix internal allowlist: no A record for $entry");
            next;
        }
        push @whitelist, @addresses;
    }
    $self->_internalHostsCache->{$key} = { at => $now, hosts => \@whitelist };
    return @whitelist;
}

sub getUid {
    my ( $self, $req, $rp, $subjectToken, $subjectTokenType ) = @_;

    if ( $subjectTokenType and $subjectTokenType ne 'access_token' ) {
        $self->logger->debug(
            "Matrix given token isn't declared as access_token");
        return 0;
    }

    my $ua = $self->_paranoidUa( $req->data->{matrixInternalHosts} );
    my $serverName     = $req->param('subject_issuer');
    my ( $subject_issuer, $srvUrl ) = $self->serverResolve( $serverName, $ua );
    unless ($subject_issuer) {
        $self->logger->debug(
            "Unable to resolve Matrix server "
              . $self->_logExcerpt($serverName) );
        return 0;
    }

    $self->logger->debug(
        "Token exchange asked for a Matrix token on "
          . $self->_logExcerpt($subject_issuer)
          . ( $srvUrl ? ' at ' . $self->_logExcerpt($srvUrl) : '' ) );

    my ( $matrixSub, $uid, $domain ) =
      $self->validateMatrixToken( $subject_issuer, $subjectToken, $ua,
        $srvUrl );

    unless ($matrixSub) {
        $self->logger->debug( "Matrix token rejected by "
              . $self->_logExcerpt($subject_issuer) );
        return 0;
    }

    # A server is only trusted for its own users
    unless ( lc($domain) eq lc($serverName) ) {
        $self->userLogger->error(
            'Matrix server '
              . $self->_logExcerpt($serverName)
              . ' answered for foreign user '
              . $self->_logExcerpt($matrixSub) );
        return 0;
    }

    # The Matrix "sub" grammar accepted from a server (Common::Matrix) is far
    # wider than a login: it still allows LDAP filter metacharacters such as
    # "(", ")", "*", "|", "&" and "\". Restrict the localpart to the Matrix
    # spec grammar, then match the resolved login against userControl, exactly
    # as every core entry point does before a value reaches a UserDB filter.
    # Without this, a server could smuggle an LDAP filter through its localpart
    # and resolve to another directory user (GHSA-7pf3).
    #
    # The grammar is matched case-insensitively on purpose: the Matrix spec
    # requires new localparts to be lowercase but still allows historical
    # uppercase ones, and uppercase letters are no injection risk. userControl
    # remains the authoritative gate.
    unless ( $uid =~ m{\A[a-z0-9._=/+-]+\z}i ) {
        $self->userLogger->error(
            'Matrix server '
              . $self->_logExcerpt($serverName)
              . ' sent an invalid localpart: '
              . $self->_logExcerpt($matrixSub) );
        return 0;
    }

    # With the "mail" mapping the login is "localpart@domain", so userControl
    # must permit "@" (the LLNG default, ^[\w\.\-@]+$, does). A deployment that
    # has narrowed userControl to exclude "@" will reject mail-mapped exchanges:
    # that is the intended defense-in-depth, on top of the localpart grammar.
    my $login =
      $req->data->{matrixMailMapping} ? "$uid\@" . lc($domain) : $uid;
    my $control = $self->conf->{userControl};
    if ( defined $control and length $control and $login !~ /$control/ ) {
        $self->userLogger->error(
                'Matrix user '
              . $self->_logExcerpt($login)
              . ' refused by userControl' );
        return 0;
    }
    return $self->_checkTarget( $req, $login ) ? $login : 0;
}

# Apply the access rule and the scope rules of the target. LLNG 2.24 does it in
# the parent class, the previous versions issue the tokens without them: do the
# same here for these, where the user is known but nothing is issued yet.
#
# The rules see what the parent class reads from the user database, not an SSO
# session: authenticationLevel is the one of the authentication module of the
# portal.
sub _checkTarget {
    my ( $self, $req, $uid ) = @_;
    return 1 if $self->can('_grantedScope');
    my $targetRp = $req->data->{matrixTargetRp};

    $req->user($uid);
    $req->steps( [
            'getUser',        'setAuthSessionInfo',
            'setSessionInfo', $self->p->groupsAndMacros,
            'setLocalGroups'
        ]
    );
    if ( $self->p->process($req) ) {
        $self->userLogger->warn( 'Matrix token exchange: unable to find user '
              . $self->_logExcerpt($uid) );
        return 0;
    }
    my $userData = $req->sessionInfo;

    my $rule = $self->oidc->rpRules->{$targetRp};
    if ( $rule
        and !$rule->( $req, { %$userData, _oidc_grant_type => 'tokenexchange' } )
      )
    {
        $self->userLogger->warn( 'Matrix token exchange: user '
              . $self->_logExcerpt($uid)
              . " is not authorized to access $targetRp" );

        # RFC 8693 section 2.2.2, same choice as LLNG 2.24
        $req->data->{matrixRefusal} =
          ( grep { defined and length } $req->param('audience'),
            $req->param('resource') ) ? 'invalid_target' : 'invalid_request';
        return 0;
    }

    # The parent class creates the refresh token before the core checks this
    unless ( $self->oidc->rpOptions->{$targetRp}
        ->{oidcRPMetaDataOptionsAllowOffline} )
    {
        $self->userLogger->warn( 'Matrix token exchange: offline access is not'
              . " allowed for $targetRp" );
        $req->data->{matrixRefusal} = 'invalid_grant';
        return 0;
    }

    my $scope = scalar $req->param('scope');
    $scope = 'openid' unless defined $scope and $scope =~ /\S/;
    $req->userData($userData);
    $scope = $self->oidc->getScope( $req, $targetRp, $scope );

    # "0" is refused too: the parent class would replace it by "openid"
    unless ($scope) {
        $self->userLogger->warn( 'Matrix token exchange: no requested scope can'
              . ' be granted to '
              . $self->_logExcerpt($uid)
              . " for $targetRp" );
        $req->data->{matrixRefusal} = 'invalid_scope';
        return 0;
    }

    # The parent class reads the scope from the request, and loads the user
    # again. The hooks of getScope() needed sessionInfo.
    $req->set_param( scope => $scope );
    $req->sessionInfo( {} );
    return 1;
}

1;
