package Lemonldap::NG::Portal::Plugins::OIDCJar;

use strict;
use Digest::SHA qw(sha256_hex);
use Encode qw(encode_utf8);
use JSON;
use LWP::UserAgent;
use MIME::Base64 qw(decode_base64url);
use Mouse;
use URI;
use Lemonldap::NG::Common::OpenIDConnect::Constants
  qw(ENC_ALG_SUPPORTED ENC_SUPPORTED);
use Lemonldap::NG::Common::Session;
use Lemonldap::NG::Portal::Main::Constants qw(PE_OK PE_ERROR);

extends 'Lemonldap::NG::Portal::Lib::OIDCPlugin';

our $VERSION = '2.23.0';

use constant RESUME_KEY => 'llng_jar_resume';

use constant hook => {
    oidcGotRequest                    => 'processJarRequest',
    oidcGenerateCode                  => 'closeJti',
    oidcGenerateAuthorizationResponse => 'closeJti',
    oidcGenerateMetadata              => 'advertiseJarMetadata',
};

sub init {
    my ($self) = @_;
    return unless $self->SUPER::init;

    # The core fetches a request_uri in exportRequestParameters() (beforeAuth)
    # before our oidcGotRequest hook, including for an unauthenticated
    # request. Route that fetch through the hardened one while this plugin is
    # loaded, so the pre-auth path does not follow redirects either.
    $self->_installCoreFetchGuard;
    return 1;
}

sub _supportedSigAlg {
    my ($self) = @_;
    my @algs = qw/HS256 HS384 HS512/;
    if ( ( $self->conf->{oidcServiceKeyTypeSig} // '' ) eq 'EC' ) {
        push @algs, qw/ES256 ES256K ES384 ES512 EdDSA/;
    }
    else {
        push @algs, qw/RS256 RS384 RS512 PS256 PS384 PS512/;
    }

    # JAR: 'none' is never advertised (RFC 9101 §6.1).
    return \@algs;
}

# Entry point, fires at Issuer/OpenIDConnect.pm:343
sub processJarRequest {
    my ( $self, $req, $oidc_request ) = @_;

    # PAR may call us back after resolving a pushed request, and our own hook
    # may also run afterwards depending on the plugin order.
    return PE_OK if $oidc_request->{_jarRequestProcessed};

    my $client_id = $oidc_request->{client_id};
    return PE_OK unless $client_id;

    my $rp = $self->oidc->getRP($client_id);
    return PE_OK unless $rp;

    # A PAR request_uri is not a request object URI. Leave it to oidc-par,
    # which will call us back on the request it resolved. This keeps JAR
    # working whatever the plugin order.
    if (    $oidc_request->{request_uri}
        and $oidc_request->{request_uri} =~
        /\Aurn:ietf:params:oauth:request_uri:/
        and $self->_parPlugin )
    {
        return PE_OK;
    }

    $oidc_request->{_jarRequestProcessed} = 1;

    my $rpOpts = $self->oidc->rpOptions->{$rp} || {};

    if (   $rpOpts->{oidcRPMetaDataOptionsRequireSignedRequestObject}
        && !$oidc_request->{request}
        && !$oidc_request->{request_uri} )
    {
        return $self->_jarError( $req, $oidc_request, 'request_not_supported',
            'Signed request object is required for this client' );
    }

    if ( my $uri = $oidc_request->{request_uri} ) {
        unless (
            $self->oidc->isUriAllowedForRP(
                $uri, $rp, 'oidcRPMetaDataOptionsRequestUris', 1
            )
          )
        {
            return $self->_jarError( $req, $oidc_request,
                'invalid_request_uri', "request_uri not allowed for $rp" );
        }

        my $jwt = $self->_fetchRequestUri($uri);
        return $self->_jarError( $req, $oidc_request,
            'invalid_request_uri', 'Unable to resolve request_uri' )
          unless defined $jwt;

        $oidc_request->{request} = $jwt;
        delete $oidc_request->{request_uri};
    }

    if ( my $jwt = $oidc_request->{request} ) {

        # Checked before the decryption, then on the decrypted object
        return $self->_jarError( $req, $oidc_request,
            'invalid_request_object',
            'JAR request object is compressed or malformed' )
          unless $self->_isPlainJwt($jwt);

        my $decrypted = $self->_maybeDecrypt($jwt);
        return $self->_jarError( $req, $oidc_request,
            'invalid_request_object', 'Unable to decrypt JAR request object' )
          unless defined $decrypted;
        return $self->_jarError( $req, $oidc_request,
            'invalid_request_object',
            'JAR request object is compressed or malformed' )
          unless $self->_isPlainJwt($decrypted);
        $oidc_request->{request} = $decrypted;

        my ( $claims, $err ) =
          $self->_extractAndValidateClaims( $req, $decrypted, $rp );
        if ($err) {
            return $self->_jarError( $req, $oidc_request,
                'invalid_request_object', $err );
        }
        my $h = $self->_applyRequestObject( $req, $oidc_request, $claims );

        # The user refuses the consent: this is an answer too, but the core
        # has no hook for it.
        return $self->closeJti($req)
          if $h == PE_OK and $self->_consentRefused($req);
        return $h;
    }

    return PE_OK;
}

# RFC 9101 section 6.3: only the parameters of the request object may be used.
# The core lets them override those of the URL, but keeps the URL value of a
# parameter the client did not sign. Drop everything else here, and give the
# signed values to the plugins, which the core only merges after this hook.
sub _applyRequestObject {
    my ( $self, $req, $oidc_request, $claims ) = @_;

    # The core compares client_id and response_type with the request object:
    # leave it the received values. The keys starting with "_" are set by the
    # plugins.
    my @ignored;
    for my $param ( grep { !/^(?:_.*|request|client_id)\z/s }
        keys %$oidc_request )
    {
        if ( exists $claims->{$param} ) {
            next if $param eq 'response_type';
        }
        else {
            push @ignored, $param;
        }
        delete $oidc_request->{$param};
    }
    # The names an administrator needs when a client signs too little
    my $level =
      ( grep {
            /^(?:response_type|scope|redirect_uri|state|nonce|code_challenge)\z/
        } @ignored ) ? 'notice' : 'info';
    $self->logger->$level(
        'JAR: ignored parameters, not in the request object: '
          . $self->_logExcerpt( join( ', ', sort @ignored ) ) )
      if @ignored;

    # RFC 9101 section 4: request and request_uri are not valid claims
    for my $param ( grep { !/^(?:_.*|request|request_uri|client_id)\z/s }
        keys %$claims )
    {
        $oidc_request->{$param} //= $claims->{$param};
    }

    # Plugins must not fall back to the front-channel parameters any more
    $oidc_request->{_requestObjectApplied} = 1;

    # They may have run before us: call them back on the signed parameters, so
    # that the result does not depend on the plugin order.
    delete $oidc_request->{_jarmRequestProcessed};
    for (
        [ OIDCJarm               => 'processJarmRequest' ],
        [ OIDCRichAuthRequest    => 'parseAuthorizationDetails' ],
        [ OIDCResourceIndicators => 'captureResourceParam' ],
        [ OIDCGrantManagement    => 'parseGrantManagementParam' ],
      )
    {
        my ( $name, $method ) = @$_;
        my $plugin =
          $self->p->loadedModules->{"Lemonldap::NG::Portal::Plugins::$name"};
        next unless $plugin and $plugin->can($method);
        my $h = $plugin->$method( $req, $oidc_request );
        return $h unless $h == PE_OK;
    }
    return PE_OK;
}

# Crypt::JWT inflates a JWS or JWE whose header has "zip", without limit before
# 0.038. RFC 7515 has no such header for a JWS; it is optional in a JWE (RFC
# 7516) and anyone can encrypt for the OP, so it is refused there too. Only the
# compact serialization (3 or 5 parts) is accepted, as RFC 9101 requires. The
# core logs parts of the header ("alg", "kid"): refuse control characters.
sub _isPlainJwt {
    my ( $self, $jwt ) = @_;
    my ($part) = $jwt =~ /\A([\w-]+)(?:(?:\.[\w-]*){2}){1,2}\z/a or return 0;
    my $header = eval { decode_json( decode_base64url($part) ) };
    return 0 unless ref $header eq 'HASH' and !exists $header->{zip};

    my @todo = ($header);
    while (@todo) {
        my $item = shift @todo;
        if    ( ref $item eq 'HASH' )  { push @todo, %$item }
        elsif ( ref $item eq 'ARRAY' ) { push @todo, @$item }
        elsif ( ( $item // '' ) =~ /[\x00-\x1F\x7F-\x9F]/ ) { return 0 }
    }
    return 1;
}

# Verify signature, then validate iss / aud / exp / nbf / iat / jti claims
# as required by RFC 9101 §10.2.
sub _extractAndValidateClaims {
    my ( $self, $req, $jwt, $rp ) = @_;

    my ( $claims, $alg ) = $self->oidc->decodeJWT( $jwt, undef, $rp );
    return ( undef, 'JAR signature verification failed' ) unless defined $claims;
    return ( undef, 'JAR request object payload is not a JSON object' )
      unless ref($claims) eq 'HASH';

    my $expectedAlg =
      $self->oidc->rpOptions->{$rp}->{oidcRPMetaDataOptionsJarSigAlg};
    if ( defined $expectedAlg and $expectedAlg ne '' ) {
        return ( undef,
                "Request object alg '"
              . $self->_logExcerpt($alg)
              . "' does not match expected '$expectedAlg'" )
          unless defined $alg and $alg eq $expectedAlg;
    }

    my $now  = time;
    my $skew = $self->conf->{oidcJarClockSkew} // 30;

    my $client_id =
      $self->oidc->rpOptions->{$rp}->{oidcRPMetaDataOptionsClientID};
    if ( defined $claims->{iss} and $claims->{iss} ne $client_id ) {
        return ( undef, "iss claim does not match client_id" );
    }

    if ( defined $claims->{aud} ) {
        my $expected = $self->oidc->get_issuer($req);
        my @auds =
          ref( $claims->{aud} ) eq 'ARRAY'
          ? @{ $claims->{aud} }
          : ( $claims->{aud} );
        unless ( grep { $_ eq $expected } @auds ) {
            return ( undef,
                "aud claim does not match issuer identifier ($expected)" );
        }
    }

    if ( defined $claims->{exp} ) {
        my $exp = $self->_numericDate( $claims->{exp} );
        return ( undef, "exp claim is not a NumericDate" )
          unless defined $exp;
        return ( undef, "Request object is expired" )
          if $exp + $skew < $now;
        $claims->{exp} = $exp;
    }

    if ( defined $claims->{nbf} ) {
        my $nbf = $self->_numericDate( $claims->{nbf} );
        return ( undef, "nbf claim is not a NumericDate" )
          unless defined $nbf;
        return ( undef, "Request object is not yet valid" )
          if $nbf - $skew > $now;
        $claims->{nbf} = $nbf;
    }

    if ( defined $claims->{iat} ) {
        my $iat = $self->_numericDate( $claims->{iat} );
        return ( undef, "iat claim is not a NumericDate" )
          unless defined $iat;
        my $maxAge =
          $self->oidc->rpOptions->{$rp}->{oidcRPMetaDataOptionsJarMaxAge};
        if ( $maxAge and $iat + $maxAge + $skew < $now ) {
            return ( undef,
                "Request object iat is older than max age ($maxAge s)" );
        }
        $claims->{iat} = $iat;
    }

    if ( defined $claims->{jti} ) {
        my $jti = $claims->{jti};
        return ( undef, "jti claim must be a non-empty string" )
          if ref $jti or !length $jti;
        my $replay = $self->_checkAndStoreJti( $req, $jwt, $rp, $claims );
        return ( undef, $replay ) if $replay;
    }

    return ( $claims, undef );
}

# RFC 7519 NumericDate: a finite number. Reject references, NaN, Inf and
# anything that is not a plain decimal number (numeric strings are accepted
# for clients that already send them).
sub _numericDate {
    my ( $self, $value ) = @_;
    return undef if ref $value;
    return undef unless defined $value;
    return undef
      unless $value =~
      /\A-?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?\z/;
    my $number = $value + 0;
    return undef unless $number - $number == 0;    # NaN or infinite
    return $number;
}

# Return the loaded PAR server plugin, if any.
sub _parPlugin {
    my ($self) = @_;
    return $self->p->loadedModules
      ->{'Lemonldap::NG::Portal::Plugins::OIDCPushedAuthRequest'};
}

# Anti-replay: a session keyed by sha256(rp . jti) is stored for the lifetime
# of the request object. Any second sighting is a replay, except when the portal
# itself presents the request again before it was answered: same object, and
# either the same SSO session (consent form) or a request that the portal
# restored after a new authentication.
sub _checkAndStoreJti {
    my ( $self, $req, $jwt, $rp, $claims ) = @_;

    my $jti = $claims->{jti};

    # Digest::SHA works on bytes only. A jti decoded from a \u escape is a
    # Perl character string and would die with "Wide character" without this.
    my $jtiBytes = utf8::is_utf8($jti) ? encode_utf8($jti) : $jti;
    my $id       = sha256_hex( 'jar-jti:' . $rp . ':' . $jtiBytes );
    my %storeOpts = $self->oidc->_storeOpts();

    my $existing = Lemonldap::NG::Common::Session->new( {
            %storeOpts,
            hashStore => $self->conf->{hashedSessionStore},
            id        => $id,
            kind      => $self->oidc->sessionKind,
        }
    );
    my $digest  = sha256_hex($jwt);
    my $session = length( $req->id // '' ) ? sha256_hex( $req->id ) : '';
    if ( !$existing->error
        and $existing->data
        and defined $existing->data->{jti} )
    {
        my $pending = $existing->data->{pending} // '';
        my $owner   = $existing->data->{session} // '';
        unless (
            $pending eq $digest
            and ( ( $session and $owner eq $session )
                or ( $req->env->{ &RESUME_KEY } // '' ) eq $digest )
          )
        {
            return "JAR jti has already been used (replay detected)";
        }
        $self->logger->debug('JAR: request resumed');
        $existing->update( { session => $session } )
          if $session and $owner ne $session;
        $self->_openJti( $req, $id, $digest,
            $existing->data->{_utime} + ( $self->conf->{timeout} || 72000 ) );
        return undef;
    }

    my $now = time;
    my $ttl =
        ( $claims->{exp} && $claims->{exp} > $now )
      ? ( $claims->{exp} - $now + ( $self->conf->{oidcJarClockSkew} // 30 ) )
      : ( $self->conf->{oidcJarJtiTtl} || 600 );

    my $timeout = $self->conf->{timeout} || 72000;
    my $stored  = Lemonldap::NG::Common::Session->new( {
            %storeOpts,
            hashStore => $self->conf->{hashedSessionStore},
            id        => $id,
            kind      => $self->oidc->sessionKind,
            force     => 1,
            info      => {
                _type  => 'jar_jti',
                _utime => $now + $ttl - $timeout,
                jti    => $jtiBytes,
                rp     => $rp,

                # Until the request is answered, see closeJti()
                pending => $digest,
                session => $session,
            },
        }
    );
    if ( $stored->error ) {
        $self->logger->error(
            "JAR jti anti-replay write failed: " . $stored->error );
        return "Unable to store jti in replay cache";
    }

    $self->_openJti( $req, $id, $digest, $now + $ttl );
    return undef;
}

# True if the user pressed "Refuse" on the consent form. LLNG 2.23 replaces the
# parameter by 1 or -1 once checked, later versions keep the result apart.
sub _consentRefused {
    my ( $self, $req ) = @_;
    my $confirmed =
        $self->p->can('userConfirmed')
      ? $self->p->userConfirmed($req)
      : $req->param('confirm');
    return ( $confirmed // '' ) eq '-1';
}

# Create a session under a fixed id. True for a single caller, false if the
# record exists.
sub _createOnce {
    my ( $self, $id, $info, $ttl ) = @_;
    my %opts   = $self->oidc->_storeOpts;
    my $module = $opts{storageModule};
    my %args   = (
        %opts,
        hashStore => 0,
        kind      => $self->oidc->sessionKind,
    );

    # Stores without an exclusive creation overwrite the record. This read also
    # loads the storage module.
    return 0
      unless Lemonldap::NG::Common::Session->new( { %args, id => $id } )->error;

    # The Redis store is one of them, but Redis can do it
    if ( $module->can('_getRedis') ) {
        my $created = eval {
            $module->_getRedis( { %{ $opts{storageModuleOptions} || {} } } )
              ->set(
                $id,
                to_json( {
                        %$info,
                        _session_id   => $id,
                        _session_kind => $self->oidc->sessionKind,
                    }
                ),
                'EX', int($ttl) + 1, 'NX'
              );
        };
        $self->logger->error("Unable to write in Redis: $@") if $@;
        return $created ? 1 : 0;
    }

    # File, SQL (primary key) and LDAP fail if the id exists. `setId` only
    # creates, whereas `id` with `force` would update a record created meanwhile.
    my $session = Lemonldap::NG::Common::Session->new( {
            %args,
            storageModuleOptions =>
              { %{ $opts{storageModuleOptions} || {} }, setId => $id },
            info => $info,
        }
    );
    return $session->error ? 0 : 1;
}

# Remember the request object being processed. The core saves the environment
# with the request when it asks for a new authentication, and restores it
# afterwards: this mark does not go through the browser.
sub _openJti {
    my ( $self, $req, $id, $digest, $end ) = @_;
    $req->data->{_jarJti} = { id => $id, end => $end };
    $req->env->{ &RESUME_KEY } = $digest;
}

# Hooks: oidcGenerateCode, oidcGenerateAuthorizationResponse
# The request is answered: from now on its jti is refused for everyone.
sub closeJti {
    my ( $self, $req ) = @_;
    my $open = delete $req->data->{_jarJti} or return PE_OK;
    my $id   = $open->{id};

    # Simultaneous requests may all see a pending jti: the record, created
    # once, tells which one may answer.
    my $ttl = $open->{end} - time;
    $ttl = 0 if $ttl < 0;
    $ttl += 60;
    unless (
        $self->_createOnce(
            sha256_hex("jar-used:$id"),
            {
                _type  => 'jar_used',
                _utime => time + $ttl - ( $self->conf->{timeout} || 72000 ),
            },
            $ttl
        )
      )
    {
        $self->logger->error('JAR: request object already used');
        return PE_ERROR;
    }

    my $stored = Lemonldap::NG::Common::Session->new( {
            $self->oidc->_storeOpts(),
            hashStore => $self->conf->{hashedSessionStore},
            id        => $id,
            kind      => $self->oidc->sessionKind,
        }
    );

    # Another request answered it in the meantime
    if ( $stored->error or !$stored->data or !$stored->data->{pending} ) {
        $self->logger->error('JAR: request object already used');
        return PE_ERROR;
    }
    unless ( $stored->update( { pending => undef } ) ) {
        $self->logger->error( 'JAR: unable to update the replay cache: '
              . ( $stored->error // '' ) );
        return PE_ERROR;
    }
    return PE_OK;
}

# The core has no hook around request_uri fetching (getRequestJWT is called
# directly from Issuer::OpenIDConnect, both before and after oidcGotRequest),
# so the method itself is wrapped. The wrapper resolves the plugin instance
# from the issuer it is called on, so a portal without this plugin keeps the
# core behaviour.
#
# The first wrapper installed is the one that performs the hardened fetch
# (it replaces the core download). If the method was wrapped again by another
# module afterwards and this plugin is initialised again, the current method
# (third-party wrapper included) is wrapped as is and the new layer is a pure
# pass-through: nothing is dropped and the JAR fetch still happens exactly
# once, in the first wrapper.
our ( $coreFetchWrapper, $fetchInstalled );

sub _installCoreFetchGuard {
    my ($self) = @_;

    my $issuer = $self->oidc or return;
    my $pkg    = ref($issuer)   or return;
    my $orig   = $pkg->can('getRequestJWT') or return;
    return 1 if $coreFetchWrapper and $orig == $coreFetchWrapper;

    my $fetcher = $fetchInstalled ? 0 : 1;
    my $wrapper = sub {
        my ( $issuer, $uri ) = @_;
        my $jar = eval {
            $issuer->p->loadedModules
              ->{'Lemonldap::NG::Portal::Plugins::OIDCJar'};
        };
        return $jar->_fetchRequestUri($uri) if $jar and $fetcher;
        return $orig->( $issuer, $uri );
    };

    # Symbol table assignment needs symbolic refs: keep the override of
    # strict limited to this single statement.
    no warnings 'redefine';
    { no strict 'refs'; *{"${pkg}::getRequestJWT"} = $wrapper; }
    $coreFetchWrapper = $wrapper;
    $fetchInstalled   = 1;
    return 1;
}

# TLS options from lwpSslOpts. The environment (PERL_LWP_SSL_VERIFY_HOSTNAME,
# HTTPS_CA_*) must not turn the verification off. LWP writes these defaults
# into the hash it is given, which is the configuration itself for the agents
# of the core: when they are set, a 0 may not be the administrator's.
sub _sslOpts {
    my ($self) = @_;
    my $conf   = $self->{conf}->{lwpSslOpts};
    my %opts   = ref $conf eq 'HASH' ? %$conf : ();
    $opts{verify_hostname} = 1
      if !defined $opts{verify_hostname}
      or grep { exists $ENV{$_} }
      qw(PERL_LWP_SSL_VERIFY_HOSTNAME HTTPS_CA_FILE HTTPS_CA_DIR);
    return \%opts;
}

# Text of a remote server, or of a request, in a log line: short, and on a single line
sub _logExcerpt {
    my ( $self, $text ) = @_;
    $text = substr( $text // '', 0, 200 );
    $text =~ s/[^\x20-\x7E]/?/g;
    return $text;
}

# Build the agent that downloads a request_uri.
# This is a dedicated UA so the shared OIDC UA is never mutated.
sub _requestUriAgent {
    my ( $self, $timeout, $max ) = @_;

    # Never follow a redirect: only the URL checked against the RP allowlist
    # may be contacted, and a 302 is not a request object. max_size bounds
    # the raw response before it is read.
    my %args = (
        timeout      => $timeout,
        max_redirect => 0,
        max_size     => $max,
        send_te      => 0,
        ssl_opts     => $self->_sslOpts,
    );

    # The fetch is triggered by unauthenticated callers, and the allowlist may
    # hold wildcards or come from dynamic registration: do not let it reach
    # loopback, private or link-local addresses.
    my $ua;
    if ( $self->conf->{oidcJarAllowPrivateHosts} ) {
        $ua = LWP::UserAgent->new(%args);
    }
    else {
        require Lemonldap::NG::Portal::Plugins::OIDCJar::Agent;
        $ua = Lemonldap::NG::Portal::Plugins::OIDCJar::Agent->new(%args);
    }

    # Net::HTTP decodes a gzip transfer coding itself, buffering the whole
    # body outside max_size. Refuse any transfer coding but chunked before
    # the body is read; LWP moves the header to Client-Transfer-Encoding.
    # LWPx::ParanoidAgent ignores send_te, so this check is the only guard.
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

# Download a request_uri, enforcing scheme / destination / timeout /
# Content-Type / size.
sub _fetchRequestUri {
    my ( $self, $uri ) = @_;

    my $timeout = $self->conf->{oidcJarRequestUriTimeout} || 10;
    my $max     = $self->conf->{oidcJarRequestUriMaxSize} || 65536;

    # http is accepted for signed objects (OpenID Connect Core 6.2). LWP knows
    # other schemes (file, ftp...), which are never a request_uri.
    my $scheme = eval { URI->new($uri)->scheme } // '';
    unless ( $scheme =~ /\Ahttps?\z/ ) {
        $self->logger->error('JAR request_uri is not an http(s) URL');
        return undef;
    }

    my $resp = eval {
        $self->_requestUriAgent( $timeout, $max )->get(
            $uri,
            Accept => 'application/oauth-authz-req+jwt, application/jwt',
            'Accept-Encoding' => 'identity',
        );
    };
    my $err = $@;

    if ( $err or !$resp ) {
        $self->logger->error(
            "JAR request_uri fetch error: " . $self->_logExcerpt($err) );
        return undef;
    }
    unless ( $resp->is_success ) {
        $self->logger->error(
            "JAR request_uri fetch failed: "
              . $self->_logExcerpt( $resp->status_line ) );
        return undef;
    }

    my $ct = $resp->content_type // '';
    unless ( $ct =~ m{^application/(?:oauth-authz-req\+)?jwt\b}i ) {
        $self->logger->error( "JAR request_uri unexpected Content-Type: "
              . $self->_logExcerpt($ct) );
        return undef;
    }

    # A request object is a few KB and never needs compression: reading a
    # compressed body would decompress it in memory before the size check.
    my $ce = $resp->header('Content-Encoding') // '';
    if ( length $ce and lc($ce) ne 'identity' ) {
        $self->logger->error(
            "JAR request_uri unexpected Content-Encoding: "
              . $self->_logExcerpt($ce) );
        return undef;
    }

    # LWP marks a response cut by max_size in Client-Aborted but still
    # reports it as a success.
    if ( my $aborted = $resp->header('Client-Aborted') ) {
        my $why = $resp->header('X-Died') // "size limit $max reached";
        $self->logger->error(
            "JAR request_uri response aborted: "
              . $self->_logExcerpt("($aborted) $why") );
        return undef;
    }

    my $body = $resp->content // '';
    if ( length($body) > $max ) {
        $self->logger->error( "JAR request_uri response size "
              . length($body)
              . " exceeds limit $max" );
        return undef;
    }

    # Strip leading/trailing whitespace (some servers wrap the JWT)
    $body =~ s/\A\s+|\s+\z//g;
    return $body;
}

# If $jwt is a JWE (5 segments), decrypt it with the OP's private key.
# Returns a JWS, or undef on failure.
sub _maybeDecrypt {
    my ( $self, $jwt ) = @_;
    my $parts = ( $jwt =~ tr/.// );
    return $jwt if $parts == 2;    # 3 segments -> JWS, nothing to do
    if ( $parts == 4 ) {           # 5 segments -> JWE
        my $decoded = $self->oidc->decryptJwt($jwt);
        return ( defined $decoded and $decoded ne $jwt ) ? $decoded : undef;
    }
    $self->logger->error(
        "JAR request object has unexpected segment count: " . ( $parts + 1 ) );
    return undef;
}

# Translate an internal failure to an RFC 9101 error redirect when we have
# a usable redirect_uri, otherwise fall back to a portal error page.
sub _jarError {
    my ( $self, $req, $oidc_request, $error, $description ) = @_;

    $self->logger->error("JAR error [$error]: $description");

    my $redirect_uri = $oidc_request->{redirect_uri};
    my $client_id    = $oidc_request->{client_id};
    my $state        = $oidc_request->{state};

    if ( $client_id and $redirect_uri ) {
        my $rp = $self->oidc->getRP($client_id);
        if (
            $rp
            and $self->oidc->isUriAllowedForRP(
                $redirect_uri, $rp, 'oidcRPMetaDataOptionsRedirectUris'
            )
          )
        {
            return $self->oidc->returnRedirectError( $req, $redirect_uri,
                $error, $description, undef, $state, 0 );
        }
    }

    $req->data->{_oidcJarError}            = $error;
    $req->data->{_oidcJarErrorDescription} = $description;
    return PE_ERROR;
}

# Extend discovery metadata with RFC 9101 algorithms.
sub advertiseJarMetadata {
    my ( $self, $req, $metadata ) = @_;

    $metadata->{request_object_signing_alg_values_supported} =
      $self->_supportedSigAlg;
    $metadata->{request_object_encryption_alg_values_supported} =
      ENC_ALG_SUPPORTED;
    $metadata->{request_object_encryption_enc_values_supported} = ENC_SUPPORTED;
    $metadata->{require_signed_request_object} =
      $self->_anyRpRequiresSignedRequestObject ? JSON::true : JSON::false;

    return PE_OK;
}

sub _anyRpRequiresSignedRequestObject {
    my ($self) = @_;
    my $rpOpts = $self->conf->{oidcRPMetaDataOptions} || {};
    for my $rp ( keys %$rpOpts ) {
        return 1
          if $rpOpts->{$rp}->{oidcRPMetaDataOptionsRequireSignedRequestObject};
    }
    return 0;
}

1;
__END__

=head1 NAME

Lemonldap::NG::Portal::Plugins::OIDCJar - RFC 9101 (JAR) server-side support

=head1 DESCRIPTION

Adds JWT-Secured Authorization Request (JAR, RFC 9101) capabilities to the
LemonLDAP::NG OpenID Connect issuer:

=over

=item * Decrypts JWE-wrapped Request Objects using the OP service encryption
key before signature verification by the core (F<Lib/OpenIDConnect.pm>
C<decodeJWT>).

=item * Performs a hardened fetch of C<request_uri>: configurable timeout,
Content-Type check (C<application/jwt>, C<application/oauth-authz-req+jwt>),
response size limit, and no access to loopback, private or link-local
addresses unless C<oidcJarAllowPrivateHosts> is set.

=item * Enforces
C<oidcRPMetaDataOptionsRequireSignedRequestObject> by rejecting plain
authorization requests with the RFC 9101 C<request_not_supported> error.

=item * Emits the RFC 9101 error codes C<invalid_request_object>,
C<invalid_request_uri> and C<request_not_supported> back to the RP
when a usable C<redirect_uri> is available.

=item * Validates the JAR claims C<iss>, C<aud>, C<exp>, C<nbf>,
C<iat> (with per-RP C<oidcRPMetaDataOptionsJarMaxAge>) and C<jti>
(anti-replay cache backed by the OpenID Connect session store). The
clock skew is configurable globally via C<oidcJarClockSkew>.

=item * Advertises
C<request_object_signing_alg_values_supported>,
C<request_object_encryption_alg_values_supported>,
C<request_object_encryption_enc_values_supported> and
C<require_signed_request_object> in the discovery document.

=back

=cut
